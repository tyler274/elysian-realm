//! Arena-indexed lazy-thunk bytecode VM with blackholing and string contexts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use elynix_lang::{BinOp, Span, UnaryOp, parse_expr_with_depth};

use crate::builtins::{ALL_BUILTINS, BuiltinId, call_builtin};
use crate::bytecode::{AttrPlan, Chunk, ChunkId, Const, InheritPlan, KeyPlan, Op, ParamSpec};
use crate::compiler::Compiler;
use crate::json::JsonValue;
use crate::value::{
    Closure, ClosureId, EnvFrame, EnvId, ForceTransition, NixString, StepBudget, StringContext,
    ThunkCell, ThunkId, ThunkLifecycle, ThunkPayload, Value,
};
use crate::{EvalError, EvalErrorKind, EvalResult};

/// Configuration limits for [`Vm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalConfig {
    /// Maximum parser nesting depth.
    pub max_parse_depth: usize,
    /// Maximum evaluation bytecode steps.
    pub max_steps: u64,
    /// Maximum nested thunk/closure call depth.
    pub max_call_depth: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            max_parse_depth: elynix_lang::DEFAULT_MAX_DEPTH,
            max_steps: 2_000_000,
            max_call_depth: 256,
        }
    }
}

/// Arena-indexed Nix virtual machine.
pub struct Vm {
    config: EvalConfig,
    budget: StepBudget,
    call_depth: usize,
    chunks: Vec<Chunk>,
    thunks: Vec<ThunkCell>,
    envs: Vec<EnvFrame>,
    closures: Vec<Closure>,
    root_env: EnvId,
}

impl Vm {
    /// Constructs a new VM populated with standard Nix globals and `builtins.*`.
    #[must_use]
    pub fn new(config: EvalConfig) -> Self {
        let mut vm = Self {
            config,
            budget: StepBudget::new(config.max_steps),
            call_depth: 0,
            chunks: Vec::new(),
            thunks: Vec::new(),
            envs: Vec::new(),
            closures: Vec::new(),
            root_env: EnvId(0),
        };
        let root_env = vm.alloc_env(None, None);
        vm.root_env = root_env;
        vm.install_globals();
        vm
    }

    fn install_globals(&mut self) {
        let mut builtins_map = BTreeMap::new();
        for &id in ALL_BUILTINS {
            let tid = self.alloc_value(Value::Builtin(id));
            builtins_map.insert(id.name().to_string(), tid);
        }
        // Standard boolean/null constants inside `builtins` as well.
        builtins_map.insert("true".to_string(), self.alloc_value(Value::Bool(true)));
        builtins_map.insert("false".to_string(), self.alloc_value(Value::Bool(false)));
        builtins_map.insert("null".to_string(), self.alloc_value(Value::Null));

        let globals: [(&str, Value); 13] = [
            ("true", Value::Bool(true)),
            ("false", Value::Bool(false)),
            ("null", Value::Null),
            ("builtins", Value::Attrs(builtins_map)),
            ("map", Value::Builtin(BuiltinId::Map)),
            ("removeAttrs", Value::Builtin(BuiltinId::RemoveAttrs)),
            ("toString", Value::Builtin(BuiltinId::ToString)),
            ("throw", Value::Builtin(BuiltinId::Throw)),
            ("abort", Value::Builtin(BuiltinId::Abort)),
            ("baseNameOf", Value::Builtin(BuiltinId::BaseNameOf)),
            ("dirOf", Value::Builtin(BuiltinId::DirOf)),
            ("import", Value::Builtin(BuiltinId::Import)),
            ("isNull", Value::Builtin(BuiltinId::IsNull)),
        ];
        for (name, val) in globals {
            let tid = self.alloc_value(val);
            self.envs[self.root_env.0]
                .bindings
                .insert(name.to_string(), tid);
        }
    }

    /// Parses, compiles, and evaluates a Nix expression to WHNF.
    ///
    /// # Errors
    /// Returns [`EvalError`] on parse or runtime evaluation failures.
    pub fn eval_str(&mut self, src: &str) -> EvalResult<ThunkId> {
        let expr = parse_expr_with_depth(src, self.config.max_parse_depth)?;
        let mut compiler = Compiler::new();
        let root_chunk = compiler.compile_root(&expr);
        let offset = self.chunks.len();
        if offset == 0 {
            self.chunks = compiler.chunks;
            let root = self.alloc_deferred(root_chunk, self.root_env);
            let _ = self.force(root)?;
            Ok(root)
        } else {
            // Rebase newly compiled chunks onto the existing table.
            let rebased: Vec<Chunk> = compiler
                .chunks
                .into_iter()
                .map(|c| rebase_chunk(c, offset))
                .collect();
            self.chunks.extend(rebased);
            let root = self.alloc_deferred(ChunkId(root_chunk.0 + offset), self.root_env);
            let _ = self.force(root)?;
            Ok(root)
        }
    }

    /// Allocates an already-evaluated thunk in the arena.
    pub fn alloc_value(&mut self, val: Value) -> ThunkId {
        let id = ThunkId(self.thunks.len());
        self.thunks.push(ThunkCell {
            lifecycle: ThunkLifecycle::Evaluated,
            payload: ThunkPayload::Value(val),
        });
        id
    }

    /// Allocates a deferred thunk capturing `chunk` and `env`.
    pub fn alloc_deferred(&mut self, chunk: ChunkId, env: EnvId) -> ThunkId {
        let id = ThunkId(self.thunks.len());
        self.thunks.push(ThunkCell {
            lifecycle: ThunkLifecycle::Unevaluated,
            payload: ThunkPayload::Deferred { chunk, env },
        });
        id
    }

    fn alloc_env(&mut self, parent: Option<EnvId>, with_env: Option<ThunkId>) -> EnvId {
        let id = EnvId(self.envs.len());
        self.envs.push(EnvFrame {
            parent,
            bindings: BTreeMap::new(),
            with_env,
        });
        id
    }

    fn alloc_closure(&mut self, env: EnvId, param: ParamSpec, body: ChunkId) -> ClosureId {
        let id = ClosureId(self.closures.len());
        self.closures.push(Closure { env, param, body });
        id
    }

    /// Returns a cloned snapshot of a thunk's memoized value without forcing.
    #[must_use]
    pub fn get_evaluated(&self, id: ThunkId) -> Option<&Value> {
        match &self.thunks[id.0].payload {
            ThunkPayload::Value(v) => Some(v),
            ThunkPayload::Deferred { .. } => None,
        }
    }

    /// Forces a thunk to weak head normal form (WHNF) with blackholing.
    ///
    /// # Errors
    /// Returns [`EvalErrorKind::InfiniteRecursion`] if a blackhole cycle is hit.
    pub fn force(&mut self, id: ThunkId) -> EvalResult<Value> {
        match self.thunks[id.0].lifecycle.begin_force() {
            ForceTransition::AlreadyEvaluated => match &self.thunks[id.0].payload {
                ThunkPayload::Value(v) => Ok(v.clone()),
                ThunkPayload::Deferred { .. } => unreachable!("evaluated thunk must hold value"),
            },
            ForceTransition::CycleDetected => Err(EvalError::new(
                EvalErrorKind::InfiniteRecursion,
                "infinite recursion encountered while forcing thunk",
            )),
            ForceTransition::Evaluate => {
                let (chunk, env) = match self.thunks[id.0].payload {
                    ThunkPayload::Deferred { chunk, env } => (chunk, env),
                    ThunkPayload::Value(_) => unreachable!("unevaluated thunk must be deferred"),
                };
                if self.call_depth >= self.config.max_call_depth {
                    let _ = self.thunks[id.0].lifecycle.reset_on_error();
                    return Err(EvalError::new(
                        EvalErrorKind::CallDepthExceeded,
                        format!(
                            "call depth exceeded maximum of {}",
                            self.config.max_call_depth
                        ),
                    ));
                }
                self.call_depth += 1;
                let res = self.exec_chunk(chunk, env).and_then(|res_id| {
                    if res_id == id {
                        return Err(EvalError::new(
                            EvalErrorKind::InfiniteRecursion,
                            "infinite recursion encountered (self-referential thunk)",
                        ));
                    }
                    self.force(res_id)
                });
                self.call_depth -= 1;
                match res {
                    Ok(val) => {
                        self.thunks[id.0].payload = ThunkPayload::Value(val.clone());
                        let _ = self.thunks[id.0].lifecycle.finish_force();
                        Ok(val)
                    }
                    Err(err) => {
                        if err.is_catchable() {
                            let _ = self.thunks[id.0].lifecycle.reset_on_error();
                        }
                        Err(err)
                    }
                }
            }
        }
    }

    /// Recursively forces lists and attribute sets (for `deepSeq` and JSON output).
    ///
    /// # Errors
    /// Propagates any error encountered while forcing nested thunks.
    pub fn deep_force(&mut self, id: ThunkId) -> EvalResult<()> {
        let mut active = BTreeSet::new();
        self.deep_force_inner(id, &mut active)
    }

    fn deep_force_inner(&mut self, id: ThunkId, active: &mut BTreeSet<ThunkId>) -> EvalResult<()> {
        if !active.insert(id) {
            return Err(EvalError::new(
                EvalErrorKind::InfiniteRecursion,
                "infinite recursion encountered during deep evaluation",
            ));
        }
        let val = self.force(id)?;
        let res = match val {
            Value::List(items) => {
                for item in items {
                    self.deep_force_inner(item, active)?;
                }
                Ok(())
            }
            Value::Attrs(map) => {
                for v in map.into_values() {
                    self.deep_force_inner(v, active)?;
                }
                Ok(())
            }
            _ => Ok(()),
        };
        active.remove(&id);
        res
    }

    /// Forces a thunk and requires a `bool`.
    pub fn force_bool(&mut self, id: ThunkId) -> EvalResult<bool> {
        match self.force(id)? {
            Value::Bool(b) => Ok(b),
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("expected bool, found {}", other.type_name()),
            )),
        }
    }

    /// Forces a thunk and requires an `int`.
    pub fn force_int(&mut self, id: ThunkId) -> EvalResult<i64> {
        match self.force(id)? {
            Value::Int(i) => Ok(i),
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("expected int, found {}", other.type_name()),
            )),
        }
    }

    /// Forces a thunk and requires a `string`.
    pub fn force_string(&mut self, id: ThunkId) -> EvalResult<NixString> {
        match self.force(id)? {
            Value::String(s) => Ok(s),
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("expected string, found {}", other.type_name()),
            )),
        }
    }

    /// Forces a thunk and requires a `list`.
    pub fn force_list(&mut self, id: ThunkId) -> EvalResult<Vec<ThunkId>> {
        match self.force(id)? {
            Value::List(xs) => Ok(xs),
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("expected list, found {}", other.type_name()),
            )),
        }
    }

    /// Forces a thunk and requires an attribute set.
    pub fn force_attrs(&mut self, id: ThunkId) -> EvalResult<BTreeMap<String, ThunkId>> {
        match self.force(id)? {
            Value::Attrs(map) => Ok(map),
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("expected set, found {}", other.type_name()),
            )),
        }
    }

    /// Coerces a Nix value to a [`NixString`] following `builtins.toString` rules,
    /// preserving any attached [`StringContext`].
    pub fn coerce_to_string(&mut self, id: ThunkId) -> EvalResult<NixString> {
        match self.force(id)? {
            Value::String(s) => Ok(s),
            Value::Int(i) => Ok(NixString::plain(i.to_string())),
            Value::Float(f) => Ok(NixString::plain(format!("{f:.6}"))),
            Value::Bool(true) => Ok(NixString::plain("1")),
            Value::Bool(false) | Value::Null => Ok(NixString::plain("")),
            Value::Path(p) => Ok(NixString::plain(p)),
            Value::List(items) => {
                let mut text = String::new();
                let mut ctx = StringContext::empty();
                for (i, item) in items.into_iter().enumerate() {
                    if i > 0 {
                        text.push(' ');
                    }
                    let s = self.coerce_to_string(item)?;
                    text.push_str(&s.text);
                    ctx.merge(&s.context);
                }
                Ok(NixString::with_context(text, ctx))
            }
            Value::Attrs(map) => {
                if let Some(&out_path) = map.get("outPath") {
                    self.coerce_to_string(out_path)
                } else {
                    Err(EvalError::new(
                        EvalErrorKind::TypeError,
                        "cannot coerce a set without `outPath` to a string",
                    ))
                }
            }
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("cannot coerce {} to a string", other.type_name()),
            )),
        }
    }

    /// Converts a Nix thunk recursively into a [`JsonValue`].
    pub fn value_to_json(&mut self, id: ThunkId) -> EvalResult<JsonValue> {
        let mut active = BTreeSet::new();
        self.value_to_json_inner(id, &mut active)
    }

    fn value_to_json_inner(
        &mut self,
        id: ThunkId,
        active: &mut BTreeSet<ThunkId>,
    ) -> EvalResult<JsonValue> {
        if !active.insert(id) {
            return Err(EvalError::new(
                EvalErrorKind::InfiniteRecursion,
                "infinite recursion encountered while serializing to JSON",
            ));
        }
        let val = self.force(id)?;
        let res = match val {
            Value::Null => Ok(JsonValue::Null),
            Value::Bool(b) => Ok(JsonValue::Bool(b)),
            Value::Int(i) => Ok(JsonValue::Int(i)),
            Value::Float(f) => Ok(JsonValue::Float(f)),
            Value::String(s) => Ok(JsonValue::Str(s.text)),
            Value::Path(p) => Ok(JsonValue::Str(p)),
            Value::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.value_to_json_inner(item, active)?);
                }
                Ok(JsonValue::Array(out))
            }
            Value::Attrs(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k, self.value_to_json_inner(v, active)?);
                }
                Ok(JsonValue::Object(out))
            }
            other => Err(EvalError::new(
                EvalErrorKind::JsonError,
                format!("cannot convert {} to JSON", other.type_name()),
            )),
        };
        active.remove(&id);
        res
    }

    /// Converts a [`JsonValue`] into a Nix thunk tree.
    pub fn json_to_thunk(&mut self, val: &JsonValue) -> ThunkId {
        match val {
            JsonValue::Null => self.alloc_value(Value::Null),
            JsonValue::Bool(b) => self.alloc_value(Value::Bool(*b)),
            JsonValue::Int(i) => self.alloc_value(Value::Int(*i)),
            JsonValue::Float(f) => self.alloc_value(Value::Float(*f)),
            JsonValue::Str(s) => self.alloc_value(Value::String(NixString::plain(s.clone()))),
            JsonValue::Array(items) => {
                let thunks = items.iter().map(|i| self.json_to_thunk(i)).collect();
                self.alloc_value(Value::List(thunks))
            }
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), self.json_to_thunk(v));
                }
                self.alloc_value(Value::Attrs(out))
            }
        }
    }

    /// Applies a callable thunk (closure or builtin) to an argument thunk.
    pub fn apply_thunk(&mut self, func_id: ThunkId, arg_id: ThunkId) -> EvalResult<ThunkId> {
        let func = self.force(func_id)?;
        match func {
            Value::Lambda(cid) => {
                let closure = self.closures[cid.0].clone();
                let call_env = self.alloc_env(Some(closure.env), None);
                match closure.param {
                    ParamSpec::Ident(name) => {
                        self.envs[call_env.0].bindings.insert(name, arg_id);
                    }
                    ParamSpec::Attrs {
                        bind,
                        formals,
                        ellipsis,
                    } => {
                        let arg_attrs = self.force_attrs(arg_id)?;
                        if let Some(alias) = bind {
                            self.envs[call_env.0].bindings.insert(alias, arg_id);
                        }
                        let mut expected = BTreeSet::new();
                        for (name, default_chunk) in formals {
                            expected.insert(name.clone());
                            if let Some(&val) = arg_attrs.get(&name) {
                                self.envs[call_env.0].bindings.insert(name, val);
                            } else if let Some(def_chunk) = default_chunk {
                                // Defaults see the call environment (mutual formal refs!).
                                let def_thunk = self.alloc_deferred(def_chunk, call_env);
                                self.envs[call_env.0].bindings.insert(name, def_thunk);
                            } else {
                                return Err(EvalError::new(
                                    EvalErrorKind::MissingAttr,
                                    format!("function called without required argument `{name}`"),
                                ));
                            }
                        }
                        if !ellipsis {
                            for key in arg_attrs.keys() {
                                if !expected.contains(key) {
                                    return Err(EvalError::new(
                                        EvalErrorKind::TypeError,
                                        format!("function called with unexpected argument `{key}`"),
                                    ));
                                }
                            }
                        }
                    }
                }
                Ok(self.alloc_deferred(closure.body, call_env))
            }
            Value::Builtin(id) => {
                if id.arity() == 1 {
                    call_builtin(self, id, &[arg_id])
                } else {
                    Ok(self.alloc_value(Value::PartialBuiltin(id, vec![arg_id])))
                }
            }
            Value::PartialBuiltin(id, mut collected) => {
                collected.push(arg_id);
                if collected.len() == id.arity() {
                    call_builtin(self, id, &collected)
                } else {
                    Ok(self.alloc_value(Value::PartialBuiltin(id, collected)))
                }
            }
            other => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("attempted to call a value of type {}", other.type_name()),
            )),
        }
    }

    /// Evaluates arithmetic (`+`, `-`, `*`, `/`) or string/path concatenation.
    pub fn eval_arith(&mut self, op: BinOp, lhs: ThunkId, rhs: ThunkId) -> EvalResult<ThunkId> {
        let lv = self.force(lhs)?;
        let rv = self.force(rhs)?;
        match (op, lv, rv) {
            (BinOp::Add, Value::Int(a), Value::Int(b)) => a
                .checked_add(b)
                .map(|r| self.alloc_value(Value::Int(r)))
                .ok_or_else(|| EvalError::new(EvalErrorKind::Arithmetic, "integer overflow")),
            (BinOp::Sub, Value::Int(a), Value::Int(b)) => a
                .checked_sub(b)
                .map(|r| self.alloc_value(Value::Int(r)))
                .ok_or_else(|| EvalError::new(EvalErrorKind::Arithmetic, "integer overflow")),
            (BinOp::Mul, Value::Int(a), Value::Int(b)) => a
                .checked_mul(b)
                .map(|r| self.alloc_value(Value::Int(r)))
                .ok_or_else(|| EvalError::new(EvalErrorKind::Arithmetic, "integer overflow")),
            (BinOp::Div, Value::Int(a), Value::Int(b)) => {
                if b == 0 {
                    return Err(EvalError::new(
                        EvalErrorKind::Arithmetic,
                        "division by zero",
                    ));
                }
                a.checked_div(b)
                    .map(|r| self.alloc_value(Value::Int(r)))
                    .ok_or_else(|| EvalError::new(EvalErrorKind::Arithmetic, "integer overflow"))
            }
            (BinOp::Add, Value::Float(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a + b)))
            }
            (BinOp::Add, Value::Int(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a as f64 + b)))
            }
            (BinOp::Add, Value::Float(a), Value::Int(b)) => {
                Ok(self.alloc_value(Value::Float(a + b as f64)))
            }
            (BinOp::Sub, Value::Float(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a - b)))
            }
            (BinOp::Sub, Value::Int(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a as f64 - b)))
            }
            (BinOp::Sub, Value::Float(a), Value::Int(b)) => {
                Ok(self.alloc_value(Value::Float(a - b as f64)))
            }
            (BinOp::Mul, Value::Float(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a * b)))
            }
            (BinOp::Mul, Value::Int(a), Value::Float(b)) => {
                Ok(self.alloc_value(Value::Float(a as f64 * b)))
            }
            (BinOp::Mul, Value::Float(a), Value::Int(b)) => {
                Ok(self.alloc_value(Value::Float(a * b as f64)))
            }
            (BinOp::Div, Value::Float(a), Value::Float(b)) => {
                if b == 0.0 {
                    return Err(EvalError::new(
                        EvalErrorKind::Arithmetic,
                        "division by zero",
                    ));
                }
                Ok(self.alloc_value(Value::Float(a / b)))
            }
            (BinOp::Div, Value::Int(a), Value::Float(b)) => {
                if b == 0.0 {
                    return Err(EvalError::new(
                        EvalErrorKind::Arithmetic,
                        "division by zero",
                    ));
                }
                Ok(self.alloc_value(Value::Float(a as f64 / b)))
            }
            (BinOp::Div, Value::Float(a), Value::Int(b)) => {
                if b == 0 {
                    return Err(EvalError::new(
                        EvalErrorKind::Arithmetic,
                        "division by zero",
                    ));
                }
                Ok(self.alloc_value(Value::Float(a / b as f64)))
            }
            (BinOp::Add, Value::String(a), Value::String(b)) => {
                Ok(self.alloc_value(Value::String(a.concat(&b))))
            }
            (BinOp::Add, Value::String(a), other) => {
                let b_id = self.alloc_value(other);
                let b = self.coerce_to_string(b_id)?;
                Ok(self.alloc_value(Value::String(a.concat(&b))))
            }
            (BinOp::Add, Value::Path(a), Value::String(b)) => {
                Ok(self.alloc_value(Value::Path(format!("{a}{}", b.text))))
            }
            (op, l, r) => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!(
                    "cannot apply {op:?} to {} and {}",
                    l.type_name(),
                    r.type_name()
                ),
            )),
        }
    }

    /// Compares two values for `<`, `<=`, `>`, `>=`, and `builtins.lessThan`.
    pub fn compare_values(&mut self, lhs: ThunkId, rhs: ThunkId) -> EvalResult<Ordering> {
        let lv = self.force(lhs)?;
        let rv = self.force(rhs)?;
        match (lv, rv) {
            (Value::Int(a), Value::Int(b)) => Ok(a.cmp(&b)),
            (Value::Float(a), Value::Float(b)) => a.partial_cmp(&b).ok_or_else(|| {
                EvalError::new(EvalErrorKind::TypeError, "cannot compare NaN values")
            }),
            (Value::Int(a), Value::Float(b)) => (a as f64).partial_cmp(&b).ok_or_else(|| {
                EvalError::new(EvalErrorKind::TypeError, "cannot compare NaN values")
            }),
            (Value::Float(a), Value::Int(b)) => a.partial_cmp(&(b as f64)).ok_or_else(|| {
                EvalError::new(EvalErrorKind::TypeError, "cannot compare NaN values")
            }),
            (Value::String(a), Value::String(b)) => Ok(a.text.cmp(&b.text)),
            (Value::Path(a), Value::Path(b)) => Ok(a.cmp(&b)),
            (Value::List(a), Value::List(b)) => {
                for (x, y) in a.iter().zip(b.iter()) {
                    let ord = self.compare_values(*x, *y)?;
                    if ord != Ordering::Equal {
                        return Ok(ord);
                    }
                }
                Ok(a.len().cmp(&b.len()))
            }
            (l, r) => Err(EvalError::new(
                EvalErrorKind::TypeError,
                format!("cannot compare {} and {}", l.type_name(), r.type_name()),
            )),
        }
    }

    /// Deep structural equality matching Nix `==` semantics.
    pub fn values_equal(&mut self, lhs: ThunkId, rhs: ThunkId) -> EvalResult<bool> {
        if lhs == rhs {
            // Wait: in Nix, identical thunk references compare equal even for floats/functions.
            return Ok(true);
        }
        let lv = self.force(lhs)?;
        let rv = self.force(rhs)?;
        match (lv, rv) {
            (Value::Null, Value::Null) => Ok(true),
            (Value::Bool(a), Value::Bool(b)) => Ok(a == b),
            (Value::Int(a), Value::Int(b)) => Ok(a == b),
            (Value::Float(a), Value::Float(b)) => Ok(a == b),
            (Value::Int(a), Value::Float(b)) => Ok((a as f64) == b),
            (Value::Float(a), Value::Int(b)) => Ok(a == (b as f64)),
            (Value::String(a), Value::String(b)) => Ok(a.text == b.text),
            (Value::Path(a), Value::Path(b)) => Ok(a == b),
            (Value::List(a), Value::List(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                for (x, y) in a.into_iter().zip(b) {
                    if !self.values_equal(x, y)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (Value::Attrs(a), Value::Attrs(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                for (k, av) in a {
                    let Some(&bv) = b.get(&k) else {
                        return Ok(false);
                    };
                    if !self.values_equal(av, bv)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn resolve_var(&mut self, env: EnvId, name: &str, span: Span) -> EvalResult<ThunkId> {
        // Pass 1: lexical bindings always shadow `with`.
        let mut cur = Some(env);
        while let Some(eid) = cur {
            if let Some(&tid) = self.envs[eid.0].bindings.get(name) {
                return Ok(tid);
            }
            cur = self.envs[eid.0].parent;
        }
        // Pass 2: dynamic `with` scopes from innermost outward.
        let mut cur = Some(env);
        while let Some(eid) = cur {
            if let Some(with_thunk) = self.envs[eid.0].with_env {
                let attrs = self.force_attrs(with_thunk)?;
                if let Some(&tid) = attrs.get(name) {
                    return Ok(tid);
                }
            }
            cur = self.envs[eid.0].parent;
        }
        Err(EvalError::new(
            EvalErrorKind::UndefinedVar,
            format!("undefined variable `{name}`"),
        )
        .with_span(span))
    }

    fn resolve_key(&mut self, key: &KeyPlan, env: EnvId) -> EvalResult<String> {
        match key {
            KeyPlan::Static(s) => Ok(s.clone()),
            KeyPlan::Dynamic(chunk) => {
                let tid = self.alloc_deferred(*chunk, env);
                Ok(self.force_string(tid)?.text)
            }
        }
    }

    fn populate_scope_bindings(
        &mut self,
        target_env: EnvId,
        outer_env: EnvId,
        attrs: &[AttrPlan],
        inherits: &[InheritPlan],
        bind_into_env: bool,
    ) -> EvalResult<BTreeMap<String, ThunkId>> {
        let mut map: BTreeMap<String, ThunkId> = BTreeMap::new();

        // Pre-allocate top-level static keys for mutual recursion in `let`/`rec`.
        if bind_into_env {
            for attr in attrs {
                if let Some(KeyPlan::Static(k)) = attr.path.first()
                    && attr.path.len() == 1
                {
                    let tid = self.alloc_deferred(attr.value, target_env);
                    self.envs[target_env.0].bindings.insert(k.clone(), tid);
                }
            }
            for inh in inherits {
                if inh.from.is_none() {
                    for key in &inh.names {
                        if let KeyPlan::Static(name) = key {
                            let tid = self.resolve_var(outer_env, name, inh.span)?;
                            self.envs[target_env.0].bindings.insert(name.clone(), tid);
                        }
                    }
                } else if let Some(src_chunk) = inh.from {
                    let src_thunk = self.alloc_deferred(src_chunk, target_env);
                    for key in &inh.names {
                        if let KeyPlan::Static(name) = key {
                            let tid = self.alloc_inherit_thunk(src_thunk, name.clone(), inh.span);
                            self.envs[target_env.0].bindings.insert(name.clone(), tid);
                        }
                    }
                }
            }
        }

        // Materialize all inherits.
        for inh in inherits {
            if let Some(src_chunk) = inh.from {
                let eval_env = if bind_into_env { target_env } else { outer_env };
                let src_thunk = self.alloc_deferred(src_chunk, eval_env);
                for key in &inh.names {
                    let name = self.resolve_key(key, eval_env)?;
                    let tid = if bind_into_env {
                        if let Some(&existing) = self.envs[target_env.0].bindings.get(&name) {
                            existing
                        } else {
                            let t = self.alloc_inherit_thunk(src_thunk, name.clone(), inh.span);
                            self.envs[target_env.0].bindings.insert(name.clone(), t);
                            t
                        }
                    } else {
                        self.alloc_inherit_thunk(src_thunk, name.clone(), inh.span)
                    };
                    if map.insert(name.clone(), tid).is_some() {
                        return Err(EvalError::new(
                            EvalErrorKind::DuplicateAttr,
                            format!("duplicate attribute `{name}`"),
                        )
                        .with_span(inh.span));
                    }
                }
            } else {
                for key in &inh.names {
                    let name = self.resolve_key(key, outer_env)?;
                    let tid = self.resolve_var(outer_env, &name, inh.span)?;
                    if map.insert(name.clone(), tid).is_some() {
                        return Err(EvalError::new(
                            EvalErrorKind::DuplicateAttr,
                            format!("duplicate attribute `{name}`"),
                        )
                        .with_span(inh.span));
                    }
                    if bind_into_env {
                        self.envs[target_env.0].bindings.insert(name, tid);
                    }
                }
            }
        }

        // Materialize attribute assignments (including dotted paths).
        let val_env = if bind_into_env { target_env } else { outer_env };
        for attr in attrs {
            let mut keys = Vec::with_capacity(attr.path.len());
            for kp in &attr.path {
                keys.push(self.resolve_key(kp, val_env)?);
            }
            let val_thunk = if bind_into_env && keys.len() == 1 {
                if let Some(&existing) = self.envs[target_env.0].bindings.get(&keys[0]) {
                    existing
                } else {
                    let t = self.alloc_deferred(attr.value, val_env);
                    self.envs[target_env.0].bindings.insert(keys[0].clone(), t);
                    t
                }
            } else {
                self.alloc_deferred(attr.value, val_env)
            };
            self.insert_nested_attr(&mut map, &keys, val_thunk, attr.span)?;
            if bind_into_env
                && keys.len() > 1
                && let Some(&top) = map.get(&keys[0])
            {
                self.envs[target_env.0]
                    .bindings
                    .insert(keys[0].clone(), top);
            }
        }
        Ok(map)
    }

    fn alloc_inherit_thunk(&mut self, src_thunk: ThunkId, name: String, span: Span) -> ThunkId {
        let mut chunk = Chunk::new();
        let src_var = "__elynix_inherit_src".to_string();
        chunk.emit(Op::LoadVar(src_var.clone()), span);
        chunk.emit(
            Op::Select {
                path: vec![KeyPlan::Static(name)],
                default: None,
            },
            span,
        );
        chunk.emit(Op::Return, span);
        let chunk_id = ChunkId(self.chunks.len());
        self.chunks.push(chunk);
        let env = self.alloc_env(None, None);
        self.envs[env.0].bindings.insert(src_var, src_thunk);
        self.alloc_deferred(chunk_id, env)
    }

    fn insert_nested_attr(
        &mut self,
        map: &mut BTreeMap<String, ThunkId>,
        keys: &[String],
        val_thunk: ThunkId,
        span: Span,
    ) -> EvalResult<()> {
        let Some((head, tail)) = keys.split_first() else {
            return Ok(());
        };
        if tail.is_empty() {
            if map.insert(head.clone(), val_thunk).is_some() {
                return Err(EvalError::new(
                    EvalErrorKind::DuplicateAttr,
                    format!("attribute `{head}` already defined"),
                )
                .with_span(span));
            }
            return Ok(());
        }
        if let Some(&existing_id) = map.get(head) {
            let mut inner = match &self.thunks[existing_id.0].payload {
                ThunkPayload::Value(Value::Attrs(m)) => m.clone(),
                _ => {
                    return Err(EvalError::new(
                        EvalErrorKind::DuplicateAttr,
                        format!("attribute `{head}` cannot be merged with nested path"),
                    )
                    .with_span(span));
                }
            };
            self.insert_nested_attr(&mut inner, tail, val_thunk, span)?;
            self.thunks[existing_id.0].payload = ThunkPayload::Value(Value::Attrs(inner));
        } else {
            let mut inner = BTreeMap::new();
            self.insert_nested_attr(&mut inner, tail, val_thunk, span)?;
            let nested_id = self.alloc_value(Value::Attrs(inner));
            map.insert(head.clone(), nested_id);
        }
        Ok(())
    }

    fn exec_chunk(&mut self, chunk_id: ChunkId, env: EnvId) -> EvalResult<ThunkId> {
        let ops = self.chunks[chunk_id.0].ops.clone();
        let spans = self.chunks[chunk_id.0].spans.clone();
        let consts = self.chunks[chunk_id.0].consts.clone();
        let mut stack: Vec<ThunkId> = Vec::new();
        let mut ip = 0usize;

        while ip < ops.len() {
            if !self.budget.tick() {
                return Err(EvalError::new(
                    EvalErrorKind::StepLimitExceeded,
                    format!("evaluation exceeded step limit of {}", self.budget.limit()),
                ));
            }
            let span = spans[ip];
            let op = &ops[ip];
            ip += 1;

            match op {
                Op::LoadConst(idx) => {
                    let val = match &consts[*idx] {
                        Const::Int(i) => Value::Int(*i),
                        Const::Float(f) => Value::Float(*f),
                        Const::Str(s) => Value::String(NixString::plain(s.clone())),
                        Const::Path(p) => Value::Path(p.clone()),
                        Const::SearchPath(s) => Value::Path(format!("<{s}>")),
                        Const::Uri(u) => Value::String(NixString::plain(u.clone())),
                    };
                    stack.push(self.alloc_value(val));
                }
                Op::LoadVar(name) => {
                    let tid = self.resolve_var(env, name, span)?;
                    stack.push(tid);
                }
                Op::MakeThunk(cid) => {
                    stack.push(self.alloc_deferred(*cid, env));
                }
                Op::MakeList(count) => {
                    let start = stack.len().saturating_sub(*count);
                    let items = stack.split_off(start);
                    stack.push(self.alloc_value(Value::List(items)));
                }
                Op::MakeAttrs {
                    recursive,
                    attrs,
                    inherits,
                } => {
                    let target_env = if *recursive {
                        self.alloc_env(Some(env), None)
                    } else {
                        env
                    };
                    let map =
                        self.populate_scope_bindings(target_env, env, attrs, inherits, *recursive)?;
                    stack.push(self.alloc_value(Value::Attrs(map)));
                }
                Op::LetIn {
                    attrs,
                    inherits,
                    body,
                } => {
                    let let_env = self.alloc_env(Some(env), None);
                    let _ = self.populate_scope_bindings(let_env, env, attrs, inherits, true)?;
                    stack.push(self.alloc_deferred(*body, let_env));
                }
                Op::With {
                    env: with_chunk,
                    body,
                } => {
                    let with_thunk = self.alloc_deferred(*with_chunk, env);
                    let child_env = self.alloc_env(Some(env), Some(with_thunk));
                    stack.push(self.alloc_deferred(*body, child_env));
                }
                Op::MakeLambda { param, body } => {
                    let cid = self.alloc_closure(env, param.clone(), *body);
                    stack.push(self.alloc_value(Value::Lambda(cid)));
                }
                Op::Call => {
                    let arg = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Call arg")
                    })?;
                    let func = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Call func")
                    })?;
                    let res = self.apply_thunk(func, arg).map_err(|e| e.with_span(span))?;
                    stack.push(res);
                }
                Op::Select { path, default } => {
                    let mut cur = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Select")
                    })?;
                    let mut missing = false;
                    let mut missing_key = String::new();
                    for kp in path {
                        let key = self.resolve_key(kp, env)?;
                        match self.force(cur)? {
                            Value::Attrs(map) => {
                                if let Some(&next) = map.get(&key) {
                                    cur = next;
                                } else {
                                    missing = true;
                                    missing_key = key;
                                    break;
                                }
                            }
                            other => {
                                if default.is_some() {
                                    missing = true;
                                    missing_key = key;
                                    break;
                                }
                                return Err(EvalError::new(
                                    EvalErrorKind::TypeError,
                                    format!(
                                        "cannot select attribute `{key}` from {}",
                                        other.type_name()
                                    ),
                                )
                                .with_span(span));
                            }
                        }
                    }
                    if missing {
                        if let Some(def_chunk) = default {
                            stack.push(self.alloc_deferred(*def_chunk, env));
                        } else {
                            return Err(EvalError::new(
                                EvalErrorKind::MissingAttr,
                                format!("attribute `{missing_key}` missing"),
                            )
                            .with_span(span));
                        }
                    } else {
                        stack.push(cur);
                    }
                }
                Op::HasAttr(path) => {
                    let mut cur = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on HasAttr")
                    })?;
                    let mut found = true;
                    for kp in path {
                        let key = self.resolve_key(kp, env)?;
                        match self.force(cur)? {
                            Value::Attrs(map) => {
                                if let Some(&next) = map.get(&key) {
                                    cur = next;
                                } else {
                                    found = false;
                                    break;
                                }
                            }
                            _ => {
                                found = false;
                                break;
                            }
                        }
                    }
                    stack.push(self.alloc_value(Value::Bool(found)));
                }
                Op::Unary(uop) => {
                    let arg = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Unary")
                    })?;
                    let val = self.force(arg)?;
                    let out = match (uop, val) {
                        (UnaryOp::Neg, Value::Int(i)) => {
                            let neg = i.checked_neg().ok_or_else(|| {
                                EvalError::new(EvalErrorKind::Arithmetic, "integer overflow")
                            })?;
                            Value::Int(neg)
                        }
                        (UnaryOp::Neg, Value::Float(f)) => Value::Float(-f),
                        (UnaryOp::Not, Value::Bool(b)) => Value::Bool(!b),
                        (op, other) => {
                            return Err(EvalError::new(
                                EvalErrorKind::TypeError,
                                format!("cannot apply {op:?} to {}", other.type_name()),
                            )
                            .with_span(span));
                        }
                    };
                    stack.push(self.alloc_value(out));
                }
                Op::Binary(bop) => {
                    let rhs = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Binary rhs")
                    })?;
                    let lhs = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Binary lhs")
                    })?;
                    let res = match bop {
                        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                            self.eval_arith(*bop, lhs, rhs)?
                        }
                        BinOp::Concat => {
                            let mut a = self.force_list(lhs)?;
                            let b = self.force_list(rhs)?;
                            a.extend(b);
                            self.alloc_value(Value::List(a))
                        }
                        BinOp::Update => {
                            let mut a = self.force_attrs(lhs)?;
                            let b = self.force_attrs(rhs)?;
                            for (k, v) in b {
                                a.insert(k, v);
                            }
                            self.alloc_value(Value::Attrs(a))
                        }
                        BinOp::Eq => {
                            let eq = self.values_equal(lhs, rhs)?;
                            self.alloc_value(Value::Bool(eq))
                        }
                        BinOp::Ne => {
                            let eq = self.values_equal(lhs, rhs)?;
                            self.alloc_value(Value::Bool(!eq))
                        }
                        BinOp::Lt => {
                            let ord = self.compare_values(lhs, rhs)?;
                            self.alloc_value(Value::Bool(ord == Ordering::Less))
                        }
                        BinOp::Le => {
                            let ord = self.compare_values(lhs, rhs)?;
                            self.alloc_value(Value::Bool(ord != Ordering::Greater))
                        }
                        BinOp::Gt => {
                            let ord = self.compare_values(lhs, rhs)?;
                            self.alloc_value(Value::Bool(ord == Ordering::Greater))
                        }
                        BinOp::Ge => {
                            let ord = self.compare_values(lhs, rhs)?;
                            self.alloc_value(Value::Bool(ord != Ordering::Less))
                        }
                        BinOp::And | BinOp::Or | BinOp::Impl => {
                            unreachable!("logical operators compile to short-circuit jumps")
                        }
                    };
                    stack.push(res);
                }
                Op::ConcatStr(count) => {
                    let start = stack.len().saturating_sub(*count);
                    let parts = stack.split_off(start);
                    let mut text = String::new();
                    let mut ctx = StringContext::empty();
                    for p in parts {
                        let s = self.coerce_to_string(p)?;
                        text.push_str(&s.text);
                        ctx.merge(&s.context);
                    }
                    stack.push(self.alloc_value(Value::String(NixString::with_context(text, ctx))));
                }
                Op::JumpIfFalse(target) => {
                    let top = *stack.last().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on JumpIfFalse")
                    })?;
                    if !self.force_bool(top)? {
                        ip = *target;
                    }
                }
                Op::JumpIfTrue(target) => {
                    let top = *stack.last().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on JumpIfTrue")
                    })?;
                    if self.force_bool(top)? {
                        ip = *target;
                    }
                }
                Op::Jump(target) => {
                    ip = *target;
                }
                Op::Pop => {
                    stack.pop();
                }
                Op::Assert => {
                    let cond = stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "stack underflow on Assert")
                    })?;
                    if !self.force_bool(cond)? {
                        return Err(EvalError::new(
                            EvalErrorKind::AssertionFailed,
                            "assertion failed",
                        )
                        .with_span(span));
                    }
                }
                Op::Return => {
                    return stack.pop().ok_or_else(|| {
                        EvalError::new(EvalErrorKind::TypeError, "empty stack on Return")
                    });
                }
            }
        }
        Err(EvalError::new(
            EvalErrorKind::TypeError,
            "bytecode chunk terminated without Return",
        ))
    }
}

fn rebase_chunk(mut chunk: Chunk, offset: usize) -> Chunk {
    let shift = |c: ChunkId| ChunkId(c.0 + offset);
    let shift_key = |k: KeyPlan| match k {
        KeyPlan::Static(s) => KeyPlan::Static(s),
        KeyPlan::Dynamic(c) => KeyPlan::Dynamic(shift(c)),
    };
    let shift_attr = |a: AttrPlan| AttrPlan {
        path: a.path.into_iter().map(shift_key).collect(),
        value: shift(a.value),
        span: a.span,
    };
    let shift_inh = |i: InheritPlan| InheritPlan {
        from: i.from.map(shift),
        names: i.names.into_iter().map(shift_key).collect(),
        span: i.span,
    };
    for op in &mut chunk.ops {
        *op = match op.clone() {
            Op::MakeThunk(c) => Op::MakeThunk(shift(c)),
            Op::MakeAttrs {
                recursive,
                attrs,
                inherits,
            } => Op::MakeAttrs {
                recursive,
                attrs: attrs.into_iter().map(shift_attr).collect(),
                inherits: inherits.into_iter().map(shift_inh).collect(),
            },
            Op::LetIn {
                attrs,
                inherits,
                body,
            } => Op::LetIn {
                attrs: attrs.into_iter().map(shift_attr).collect(),
                inherits: inherits.into_iter().map(shift_inh).collect(),
                body: shift(body),
            },
            Op::With { env, body } => Op::With {
                env: shift(env),
                body: shift(body),
            },
            Op::MakeLambda { param, body } => Op::MakeLambda {
                param: match param {
                    ParamSpec::Ident(s) => ParamSpec::Ident(s),
                    ParamSpec::Attrs {
                        bind,
                        formals,
                        ellipsis,
                    } => ParamSpec::Attrs {
                        bind,
                        formals: formals
                            .into_iter()
                            .map(|(n, d)| (n, d.map(shift)))
                            .collect(),
                        ellipsis,
                    },
                },
                body: shift(body),
            },
            Op::Select { path, default } => Op::Select {
                path: path.into_iter().map(shift_key).collect(),
                default: default.map(shift),
            },
            Op::HasAttr(path) => Op::HasAttr(path.into_iter().map(shift_key).collect()),
            other => other,
        };
    }
    chunk
}
