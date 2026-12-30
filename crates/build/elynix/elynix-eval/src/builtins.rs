//! Core Nix `builtins.*` implementations.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::json::{parse_json, to_json_string};
use crate::value::{NixString, ThunkId, Value};
use crate::vm::Vm;
use crate::{EvalError, EvalErrorKind, EvalResult};

/// Identifier for a built-in function supported by `elynix-eval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinId {
    /// `builtins.map`
    Map,
    /// `builtins.filter`
    Filter,
    /// `builtins.foldl'`
    FoldlStrict,
    /// `builtins.attrNames`
    AttrNames,
    /// `builtins.attrValues`
    AttrValues,
    /// `builtins.getAttr`
    GetAttr,
    /// `builtins.hasAttr`
    HasAttr,
    /// `builtins.listToAttrs`
    ListToAttrs,
    /// `builtins.concatStringsSep`
    ConcatStringsSep,
    /// `builtins.substring`
    Substring,
    /// `builtins.stringLength`
    StringLength,
    /// `builtins.typeOf`
    TypeOf,
    /// `builtins.toJSON`
    ToJson,
    /// `builtins.fromJSON`
    FromJson,
    /// `builtins.isNull`
    IsNull,
    /// `builtins.elem`
    Elem,
    /// `builtins.head`
    Head,
    /// `builtins.tail`
    Tail,
    /// `builtins.length`
    Length,
    /// `builtins.genList`
    GenList,
    /// `builtins.sort`
    Sort,
    /// `builtins.merge` (attribute set update `a // b`).
    Merge,
    /// `builtins.tryEval`
    TryEval,
    /// `builtins.throw`
    Throw,
    /// `builtins.abort`
    Abort,
    /// `builtins.toString`
    ToString,
    /// `builtins.add`
    Add,
    /// `builtins.sub`
    Sub,
    /// `builtins.mul`
    Mul,
    /// `builtins.div`
    Div,
    /// `builtins.lessThan`
    LessThan,
    /// `builtins.mapAttrs`
    MapAttrs,
    /// `builtins.removeAttrs`
    RemoveAttrs,
    /// `builtins.intersectAttrs`
    IntersectAttrs,
    /// `builtins.concatLists`
    ConcatLists,
    /// `builtins.concatMap`
    ConcatMap,
    /// `builtins.any`
    Any,
    /// `builtins.all`
    All,
    /// `builtins.elemAt`
    ElemAt,
    /// `builtins.seq`
    Seq,
    /// `builtins.deepSeq`
    DeepSeq,
    /// `builtins.isAttrs`
    IsAttrs,
    /// `builtins.isList`
    IsList,
    /// `builtins.isString`
    IsString,
    /// `builtins.isInt`
    IsInt,
    /// `builtins.isFloat`
    IsFloat,
    /// `builtins.isBool`
    IsBool,
    /// `builtins.isFunction`
    IsFunction,
    /// `builtins.isPath`
    IsPath,
    /// `builtins.baseNameOf`
    BaseNameOf,
    /// `builtins.dirOf`
    DirOf,
    /// `builtins.import` (stubbed cleanly with `Unsupported`).
    Import,
}

impl BuiltinId {
    /// Returns the number of curried arguments expected by this builtin.
    #[must_use]
    pub const fn arity(self) -> usize {
        match self {
            Self::AttrNames
            | Self::AttrValues
            | Self::ListToAttrs
            | Self::StringLength
            | Self::TypeOf
            | Self::ToJson
            | Self::FromJson
            | Self::IsNull
            | Self::Head
            | Self::Tail
            | Self::Length
            | Self::TryEval
            | Self::Throw
            | Self::Abort
            | Self::ToString
            | Self::ConcatLists
            | Self::IsAttrs
            | Self::IsList
            | Self::IsString
            | Self::IsInt
            | Self::IsFloat
            | Self::IsBool
            | Self::IsFunction
            | Self::IsPath
            | Self::BaseNameOf
            | Self::DirOf
            | Self::Import => 1,
            Self::Map
            | Self::Filter
            | Self::GetAttr
            | Self::HasAttr
            | Self::ConcatStringsSep
            | Self::Elem
            | Self::GenList
            | Self::Sort
            | Self::Merge
            | Self::Add
            | Self::Sub
            | Self::Mul
            | Self::Div
            | Self::LessThan
            | Self::MapAttrs
            | Self::RemoveAttrs
            | Self::IntersectAttrs
            | Self::ConcatMap
            | Self::Any
            | Self::All
            | Self::ElemAt
            | Self::Seq
            | Self::DeepSeq => 2,
            Self::FoldlStrict | Self::Substring => 3,
        }
    }

    /// Returns the Nix builtin name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Map => "map",
            Self::Filter => "filter",
            Self::FoldlStrict => "foldl'",
            Self::AttrNames => "attrNames",
            Self::AttrValues => "attrValues",
            Self::GetAttr => "getAttr",
            Self::HasAttr => "hasAttr",
            Self::ListToAttrs => "listToAttrs",
            Self::ConcatStringsSep => "concatStringsSep",
            Self::Substring => "substring",
            Self::StringLength => "stringLength",
            Self::TypeOf => "typeOf",
            Self::ToJson => "toJSON",
            Self::FromJson => "fromJSON",
            Self::IsNull => "isNull",
            Self::Elem => "elem",
            Self::Head => "head",
            Self::Tail => "tail",
            Self::Length => "length",
            Self::GenList => "genList",
            Self::Sort => "sort",
            Self::Merge => "merge",
            Self::TryEval => "tryEval",
            Self::Throw => "throw",
            Self::Abort => "abort",
            Self::ToString => "toString",
            Self::Add => "add",
            Self::Sub => "sub",
            Self::Mul => "mul",
            Self::Div => "div",
            Self::LessThan => "lessThan",
            Self::MapAttrs => "mapAttrs",
            Self::RemoveAttrs => "removeAttrs",
            Self::IntersectAttrs => "intersectAttrs",
            Self::ConcatLists => "concatLists",
            Self::ConcatMap => "concatMap",
            Self::Any => "any",
            Self::All => "all",
            Self::ElemAt => "elemAt",
            Self::Seq => "seq",
            Self::DeepSeq => "deepSeq",
            Self::IsAttrs => "isAttrs",
            Self::IsList => "isList",
            Self::IsString => "isString",
            Self::IsInt => "isInt",
            Self::IsFloat => "isFloat",
            Self::IsBool => "isBool",
            Self::IsFunction => "isFunction",
            Self::IsPath => "isPath",
            Self::BaseNameOf => "baseNameOf",
            Self::DirOf => "dirOf",
            Self::Import => "import",
        }
    }
}

/// All entries exposed inside the `builtins` attribute set.
pub const ALL_BUILTINS: &[BuiltinId] = &[
    BuiltinId::Map,
    BuiltinId::Filter,
    BuiltinId::FoldlStrict,
    BuiltinId::AttrNames,
    BuiltinId::AttrValues,
    BuiltinId::GetAttr,
    BuiltinId::HasAttr,
    BuiltinId::ListToAttrs,
    BuiltinId::ConcatStringsSep,
    BuiltinId::Substring,
    BuiltinId::StringLength,
    BuiltinId::TypeOf,
    BuiltinId::ToJson,
    BuiltinId::FromJson,
    BuiltinId::IsNull,
    BuiltinId::Elem,
    BuiltinId::Head,
    BuiltinId::Tail,
    BuiltinId::Length,
    BuiltinId::GenList,
    BuiltinId::Sort,
    BuiltinId::Merge,
    BuiltinId::TryEval,
    BuiltinId::Throw,
    BuiltinId::Abort,
    BuiltinId::ToString,
    BuiltinId::Add,
    BuiltinId::Sub,
    BuiltinId::Mul,
    BuiltinId::Div,
    BuiltinId::LessThan,
    BuiltinId::MapAttrs,
    BuiltinId::RemoveAttrs,
    BuiltinId::IntersectAttrs,
    BuiltinId::ConcatLists,
    BuiltinId::ConcatMap,
    BuiltinId::Any,
    BuiltinId::All,
    BuiltinId::ElemAt,
    BuiltinId::Seq,
    BuiltinId::DeepSeq,
    BuiltinId::IsAttrs,
    BuiltinId::IsList,
    BuiltinId::IsString,
    BuiltinId::IsInt,
    BuiltinId::IsFloat,
    BuiltinId::IsBool,
    BuiltinId::IsFunction,
    BuiltinId::IsPath,
    BuiltinId::BaseNameOf,
    BuiltinId::DirOf,
    BuiltinId::Import,
];

/// Executes a saturated builtin call inside `vm`.
///
/// # Errors
/// Returns [`EvalError`] on type errors, missing attributes, user throws, or
/// evaluation failures from forced arguments.
pub fn call_builtin(vm: &mut Vm, id: BuiltinId, args: &[ThunkId]) -> EvalResult<ThunkId> {
    match id {
        BuiltinId::Map => {
            let f = args[0];
            let xs = vm.force_list(args[1])?;
            let mut out = Vec::with_capacity(xs.len());
            for x in xs {
                out.push(vm.apply_thunk(f, x)?);
            }
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::Filter => {
            let pred = args[0];
            let xs = vm.force_list(args[1])?;
            let mut out = Vec::new();
            for x in xs {
                let res = vm.apply_thunk(pred, x)?;
                if vm.force_bool(res)? {
                    out.push(x);
                }
            }
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::FoldlStrict => {
            let op = args[0];
            let mut acc = args[1];
            let xs = vm.force_list(args[2])?;
            for x in xs {
                // Strict in accumulator (`foldl'`).
                let _ = vm.force(acc)?;
                let partial = vm.apply_thunk(op, acc)?;
                acc = vm.apply_thunk(partial, x)?;
            }
            let _ = vm.force(acc)?;
            Ok(acc)
        }
        BuiltinId::AttrNames => {
            let attrs = vm.force_attrs(args[0])?;
            let out = attrs
                .keys()
                .map(|k| vm.alloc_value(Value::String(NixString::plain(k.clone()))))
                .collect();
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::AttrValues => {
            let attrs = vm.force_attrs(args[0])?;
            let out = attrs.into_values().collect();
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::GetAttr => {
            let name = vm.force_string(args[0])?.text;
            let attrs = vm.force_attrs(args[1])?;
            attrs.get(&name).copied().ok_or_else(|| {
                EvalError::new(
                    EvalErrorKind::MissingAttr,
                    format!("attribute `{name}` missing"),
                )
            })
        }
        BuiltinId::HasAttr => {
            let name = vm.force_string(args[0])?.text;
            let attrs = vm.force_attrs(args[1])?;
            Ok(vm.alloc_value(Value::Bool(attrs.contains_key(&name))))
        }
        BuiltinId::ListToAttrs => {
            let xs = vm.force_list(args[0])?;
            let mut map = BTreeMap::new();
            for x in xs {
                let attrs = vm.force_attrs(x)?;
                let name_id = *attrs.get("name").ok_or_else(|| {
                    EvalError::new(
                        EvalErrorKind::MissingAttr,
                        "listToAttrs entry missing `name`",
                    )
                })?;
                let val_id = *attrs.get("value").ok_or_else(|| {
                    EvalError::new(
                        EvalErrorKind::MissingAttr,
                        "listToAttrs entry missing `value`",
                    )
                })?;
                let name = vm.force_string(name_id)?.text;
                // First entry wins in Nix `listToAttrs`.
                map.entry(name).or_insert(val_id);
            }
            Ok(vm.alloc_value(Value::Attrs(map)))
        }
        BuiltinId::ConcatStringsSep => {
            let sep = vm.force_string(args[0])?;
            let xs = vm.force_list(args[1])?;
            let mut text = String::new();
            let mut ctx = crate::value::StringContext::empty();
            for (idx, x) in xs.into_iter().enumerate() {
                if idx > 0 {
                    text.push_str(&sep.text);
                    ctx.merge(&sep.context);
                }
                let s = vm.coerce_to_string(x)?;
                text.push_str(&s.text);
                ctx.merge(&s.context);
            }
            Ok(vm.alloc_value(Value::String(NixString::with_context(text, ctx))))
        }
        BuiltinId::Substring => {
            let start = vm.force_int(args[0])?;
            let len = vm.force_int(args[1])?;
            let s = vm.force_string(args[2])?;
            if start < 0 {
                return Err(EvalError::new(
                    EvalErrorKind::OutOfBounds,
                    "substring start index must be non-negative",
                ));
            }
            let bytes = s.text.as_bytes();
            let start_u = usize::try_from(start)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end_u = if len < 0 {
                bytes.len()
            } else {
                start_u
                    .saturating_add(usize::try_from(len).unwrap_or(bytes.len()))
                    .min(bytes.len())
            };
            let slice = std::str::from_utf8(&bytes[start_u..end_u]).map_err(|_| {
                EvalError::new(
                    EvalErrorKind::BuiltinError,
                    "substring split inside UTF-8 sequence",
                )
            })?;
            Ok(vm.alloc_value(Value::String(NixString::with_context(
                slice.to_string(),
                s.context,
            ))))
        }
        BuiltinId::StringLength => {
            let s = vm.force_string(args[0])?;
            let len = i64::try_from(s.text.len()).unwrap_or(i64::MAX);
            Ok(vm.alloc_value(Value::Int(len)))
        }
        BuiltinId::TypeOf => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::String(NixString::plain(v.type_name()))))
        }
        BuiltinId::ToJson => {
            let jval = vm.value_to_json(args[0])?;
            Ok(vm.alloc_value(Value::String(NixString::plain(to_json_string(&jval)))))
        }
        BuiltinId::FromJson => {
            let s = vm.force_string(args[0])?.text;
            let jval = parse_json(&s)?;
            Ok(vm.json_to_thunk(&jval))
        }
        BuiltinId::IsNull => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Null))))
        }
        BuiltinId::Elem => {
            let needle = args[0];
            let xs = vm.force_list(args[1])?;
            for x in xs {
                if vm.values_equal(needle, x)? {
                    return Ok(vm.alloc_value(Value::Bool(true)));
                }
            }
            Ok(vm.alloc_value(Value::Bool(false)))
        }
        BuiltinId::Head => {
            let xs = vm.force_list(args[0])?;
            xs.first().copied().ok_or_else(|| {
                EvalError::new(EvalErrorKind::OutOfBounds, "`head` called on empty list")
            })
        }
        BuiltinId::Tail => {
            let xs = vm.force_list(args[0])?;
            if xs.is_empty() {
                return Err(EvalError::new(
                    EvalErrorKind::OutOfBounds,
                    "`tail` called on empty list",
                ));
            }
            Ok(vm.alloc_value(Value::List(xs[1..].to_vec())))
        }
        BuiltinId::Length => {
            let xs = vm.force_list(args[0])?;
            let len = i64::try_from(xs.len()).unwrap_or(i64::MAX);
            Ok(vm.alloc_value(Value::Int(len)))
        }
        BuiltinId::GenList => {
            let f = args[0];
            let n = vm.force_int(args[1])?;
            if n < 0 {
                return Err(EvalError::new(
                    EvalErrorKind::OutOfBounds,
                    "genList length must be non-negative",
                ));
            }
            let count = usize::try_from(n).unwrap_or(usize::MAX);
            let mut out = Vec::with_capacity(count.min(1024));
            for i in 0..count {
                let idx_thunk = vm.alloc_value(Value::Int(i64::try_from(i).unwrap_or(i64::MAX)));
                out.push(vm.apply_thunk(f, idx_thunk)?);
            }
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::Sort => {
            let cmp = args[0];
            let mut xs = vm.force_list(args[1])?;
            let mut err: Option<EvalError> = None;
            // Use stable merge sort via slice comparison so errors propagate cleanly.
            merge_sort(vm, cmp, &mut xs, &mut err);
            if let Some(e) = err {
                return Err(e);
            }
            Ok(vm.alloc_value(Value::List(xs)))
        }
        BuiltinId::Merge => {
            let mut left = vm.force_attrs(args[0])?;
            let right = vm.force_attrs(args[1])?;
            for (k, v) in right {
                left.insert(k, v);
            }
            Ok(vm.alloc_value(Value::Attrs(left)))
        }
        BuiltinId::TryEval => {
            let mut result = BTreeMap::new();
            match vm.force(args[0]) {
                Ok(_) => {
                    result.insert("success".to_string(), vm.alloc_value(Value::Bool(true)));
                    result.insert("value".to_string(), args[0]);
                }
                Err(err) if err.is_catchable() => {
                    result.insert("success".to_string(), vm.alloc_value(Value::Bool(false)));
                    result.insert("value".to_string(), vm.alloc_value(Value::Bool(false)));
                }
                Err(err) => return Err(err),
            }
            Ok(vm.alloc_value(Value::Attrs(result)))
        }
        BuiltinId::Throw => {
            let msg = vm.coerce_to_string(args[0])?.text;
            Err(EvalError::new(EvalErrorKind::Thrown, msg))
        }
        BuiltinId::Abort => {
            let msg = vm.coerce_to_string(args[0])?.text;
            Err(EvalError::new(EvalErrorKind::Aborted, msg))
        }
        BuiltinId::ToString => {
            let s = vm.coerce_to_string(args[0])?;
            Ok(vm.alloc_value(Value::String(s)))
        }
        BuiltinId::Add => vm.eval_arith(elynix_lang::BinOp::Add, args[0], args[1]),
        BuiltinId::Sub => vm.eval_arith(elynix_lang::BinOp::Sub, args[0], args[1]),
        BuiltinId::Mul => vm.eval_arith(elynix_lang::BinOp::Mul, args[0], args[1]),
        BuiltinId::Div => vm.eval_arith(elynix_lang::BinOp::Div, args[0], args[1]),
        BuiltinId::LessThan => {
            let ord = vm.compare_values(args[0], args[1])?;
            Ok(vm.alloc_value(Value::Bool(ord == Ordering::Less)))
        }
        BuiltinId::MapAttrs => {
            let f = args[0];
            let attrs = vm.force_attrs(args[1])?;
            let mut out = BTreeMap::new();
            for (k, v) in attrs {
                let key_thunk = vm.alloc_value(Value::String(NixString::plain(k.clone())));
                let partial = vm.apply_thunk(f, key_thunk)?;
                out.insert(k, vm.apply_thunk(partial, v)?);
            }
            Ok(vm.alloc_value(Value::Attrs(out)))
        }
        BuiltinId::RemoveAttrs => {
            let mut attrs = vm.force_attrs(args[0])?;
            let names = vm.force_list(args[1])?;
            let mut drop_set = BTreeSet::new();
            for n in names {
                drop_set.insert(vm.force_string(n)?.text);
            }
            attrs.retain(|k, _| !drop_set.contains(k));
            Ok(vm.alloc_value(Value::Attrs(attrs)))
        }
        BuiltinId::IntersectAttrs => {
            let a = vm.force_attrs(args[0])?;
            let b = vm.force_attrs(args[1])?;
            let mut out = BTreeMap::new();
            for (k, v) in b {
                if a.contains_key(&k) {
                    out.insert(k, v);
                }
            }
            Ok(vm.alloc_value(Value::Attrs(out)))
        }
        BuiltinId::ConcatLists => {
            let outer = vm.force_list(args[0])?;
            let mut out = Vec::new();
            for inner_id in outer {
                let inner = vm.force_list(inner_id)?;
                out.extend(inner);
            }
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::ConcatMap => {
            let f = args[0];
            let xs = vm.force_list(args[1])?;
            let mut out = Vec::new();
            for x in xs {
                let mapped = vm.apply_thunk(f, x)?;
                let inner = vm.force_list(mapped)?;
                out.extend(inner);
            }
            Ok(vm.alloc_value(Value::List(out)))
        }
        BuiltinId::Any => {
            let pred = args[0];
            let xs = vm.force_list(args[1])?;
            for x in xs {
                let res = vm.apply_thunk(pred, x)?;
                if vm.force_bool(res)? {
                    return Ok(vm.alloc_value(Value::Bool(true)));
                }
            }
            Ok(vm.alloc_value(Value::Bool(false)))
        }
        BuiltinId::All => {
            let pred = args[0];
            let xs = vm.force_list(args[1])?;
            for x in xs {
                let res = vm.apply_thunk(pred, x)?;
                if !vm.force_bool(res)? {
                    return Ok(vm.alloc_value(Value::Bool(false)));
                }
            }
            Ok(vm.alloc_value(Value::Bool(true)))
        }
        BuiltinId::ElemAt => {
            let xs = vm.force_list(args[0])?;
            let idx = vm.force_int(args[1])?;
            if idx < 0 {
                return Err(EvalError::new(
                    EvalErrorKind::OutOfBounds,
                    format!("list index {idx} out of bounds"),
                ));
            }
            let idx_u = usize::try_from(idx).unwrap_or(usize::MAX);
            xs.get(idx_u).copied().ok_or_else(|| {
                EvalError::new(
                    EvalErrorKind::OutOfBounds,
                    format!("list index {idx} out of bounds"),
                )
            })
        }
        BuiltinId::Seq => {
            let _ = vm.force(args[0])?;
            Ok(args[1])
        }
        BuiltinId::DeepSeq => {
            vm.deep_force(args[0])?;
            Ok(args[1])
        }
        BuiltinId::IsAttrs => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Attrs(_)))))
        }
        BuiltinId::IsList => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::List(_)))))
        }
        BuiltinId::IsString => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::String(_)))))
        }
        BuiltinId::IsInt => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Int(_)))))
        }
        BuiltinId::IsFloat => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Float(_)))))
        }
        BuiltinId::IsBool => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Bool(_)))))
        }
        BuiltinId::IsFunction => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(
                v,
                Value::Lambda(_) | Value::Builtin(_) | Value::PartialBuiltin(..)
            ))))
        }
        BuiltinId::IsPath => {
            let v = vm.force(args[0])?;
            Ok(vm.alloc_value(Value::Bool(matches!(v, Value::Path(_)))))
        }
        BuiltinId::BaseNameOf => {
            let s = vm.coerce_to_string(args[0])?;
            let trimmed = s.text.trim_end_matches('/');
            let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
            Ok(vm.alloc_value(Value::String(NixString::with_context(base, s.context))))
        }
        BuiltinId::DirOf => {
            let s = vm.coerce_to_string(args[0])?;
            let trimmed = s.text.trim_end_matches('/');
            let dir = match trimmed.rsplit_once('/') {
                Some(("", _)) => "/",
                Some((parent, _)) => parent,
                None => ".",
            };
            Ok(vm.alloc_value(Value::String(NixString::with_context(dir, s.context))))
        }
        BuiltinId::Import => Err(EvalError::new(
            EvalErrorKind::Unsupported,
            "builtins.import requires filesystem loading (not available in pure evaluator)",
        )),
    }
}

fn merge_sort(vm: &mut Vm, cmp: ThunkId, xs: &mut [ThunkId], err: &mut Option<EvalError>) {
    if xs.len() <= 1 || err.is_some() {
        return;
    }
    let mid = xs.len() / 2;
    merge_sort(vm, cmp, &mut xs[..mid], err);
    merge_sort(vm, cmp, &mut xs[mid..], err);
    if err.is_some() {
        return;
    }
    let left = xs[..mid].to_vec();
    let right = xs[mid..].to_vec();
    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < left.len() && j < right.len() {
        // Stable sort: keep `left[i]` unless `right[j] < left[i]`.
        let r_lt_l = match vm
            .apply_thunk(cmp, right[j])
            .and_then(|p| vm.apply_thunk(p, left[i]))
            .and_then(|r| vm.force_bool(r))
        {
            Ok(b) => b,
            Err(e) => {
                *err = Some(e);
                return;
            }
        };
        if r_lt_l {
            xs[k] = right[j];
            j += 1;
        } else {
            xs[k] = left[i];
            i += 1;
        }
        k += 1;
    }
    while i < left.len() {
        xs[k] = left[i];
        i += 1;
        k += 1;
    }
    while j < right.len() {
        xs[k] = right[j];
        j += 1;
        k += 1;
    }
}
