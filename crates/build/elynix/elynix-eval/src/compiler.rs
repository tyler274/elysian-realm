//! Compiler lowering `elynix-lang` AST nodes into [`Chunk`] bytecode.

use elynix_lang::{AttrKey, BinOp, Binding, Expr, ExprKind, Lit, ParamPattern, StringPart};

use crate::bytecode::{AttrPlan, Chunk, ChunkId, Const, InheritPlan, KeyPlan, Op, ParamSpec};

/// Stateful bytecode compiler storing all emitted [`Chunk`]s.
#[derive(Debug, Default)]
pub struct Compiler {
    /// Compiled chunks indexed by [`ChunkId`].
    pub chunks: Vec<Chunk>,
}

impl Compiler {
    /// Creates a new compiler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compiles an expression into a fresh chunk and returns its [`ChunkId`].
    pub fn compile_root(&mut self, expr: &Expr) -> ChunkId {
        let mut chunk = Chunk::new();
        self.compile_expr(expr, &mut chunk);
        chunk.emit(Op::Return, expr.span);
        let id = ChunkId(self.chunks.len());
        self.chunks.push(chunk);
        id
    }

    fn compile_chunk(&mut self, expr: &Expr) -> ChunkId {
        self.compile_root(expr)
    }

    fn compile_expr(&mut self, expr: &Expr, chunk: &mut Chunk) {
        let span = expr.span;
        match &expr.kind {
            ExprKind::Lit(lit) => {
                let c = match lit {
                    Lit::Int(i) => Const::Int(*i),
                    Lit::Float(f) => Const::Float(*f),
                    Lit::Path(p) => Const::Path(p.clone()),
                    Lit::SearchPath(s) => Const::SearchPath(s.clone()),
                    Lit::Uri(u) => Const::Uri(u.clone()),
                };
                let idx = chunk.add_const(c);
                chunk.emit(Op::LoadConst(idx), span);
            }
            ExprKind::Ident(name) => {
                chunk.emit(Op::LoadVar(name.clone()), span);
            }
            ExprKind::Str(parts) => {
                if parts.is_empty() {
                    let idx = chunk.add_const(Const::Str(String::new()));
                    chunk.emit(Op::LoadConst(idx), span);
                } else if parts.len() == 1
                    && let StringPart::Text(t) = &parts[0]
                {
                    let idx = chunk.add_const(Const::Str(t.clone()));
                    chunk.emit(Op::LoadConst(idx), span);
                } else {
                    for part in parts {
                        match part {
                            StringPart::Text(t) => {
                                let idx = chunk.add_const(Const::Str(t.clone()));
                                chunk.emit(Op::LoadConst(idx), span);
                            }
                            StringPart::Interp(inner) => {
                                self.compile_expr(inner, chunk);
                            }
                        }
                    }
                    chunk.emit(Op::ConcatStr(parts.len()), span);
                }
            }
            ExprKind::List(items) => {
                for item in items {
                    let item_chunk = self.compile_chunk(item);
                    chunk.emit(Op::MakeThunk(item_chunk), item.span);
                }
                chunk.emit(Op::MakeList(items.len()), span);
            }
            ExprKind::Attrs(set) => {
                let (attrs, inherits) = self.compile_bindings(&set.bindings);
                chunk.emit(
                    Op::MakeAttrs {
                        recursive: set.recursive,
                        attrs,
                        inherits,
                    },
                    span,
                );
            }
            ExprKind::LetIn { bindings, body } => {
                let (attrs, inherits) = self.compile_bindings(bindings);
                let body_chunk = self.compile_chunk(body);
                chunk.emit(
                    Op::LetIn {
                        attrs,
                        inherits,
                        body: body_chunk,
                    },
                    span,
                );
            }
            ExprKind::With { env, body } => {
                let env_chunk = self.compile_chunk(env);
                let body_chunk = self.compile_chunk(body);
                chunk.emit(
                    Op::With {
                        env: env_chunk,
                        body: body_chunk,
                    },
                    span,
                );
            }
            ExprKind::Select(sel) => {
                self.compile_expr(&sel.target, chunk);
                let path = self.compile_path(&sel.path);
                let default = sel.default.as_deref().map(|d| self.compile_chunk(d));
                chunk.emit(Op::Select { path, default }, span);
            }
            ExprKind::HasAttr { target, path } => {
                self.compile_expr(target, chunk);
                let path = self.compile_path(path);
                chunk.emit(Op::HasAttr(path), span);
            }
            ExprKind::Unary { op, expr: inner } => {
                self.compile_expr(inner, chunk);
                chunk.emit(Op::Unary(*op), span);
            }
            ExprKind::Binary { op, lhs, rhs } => match op {
                BinOp::And => {
                    self.compile_expr(lhs, chunk);
                    let jf = chunk.emit(Op::JumpIfFalse(0), span);
                    chunk.emit(Op::Pop, span);
                    self.compile_expr(rhs, chunk);
                    let end = chunk.ops.len();
                    chunk.patch_jump(jf, end);
                }
                BinOp::Or => {
                    self.compile_expr(lhs, chunk);
                    let jt = chunk.emit(Op::JumpIfTrue(0), span);
                    chunk.emit(Op::Pop, span);
                    self.compile_expr(rhs, chunk);
                    let end = chunk.ops.len();
                    chunk.patch_jump(jt, end);
                }
                BinOp::Impl => {
                    // a -> b  ===  !a || b
                    self.compile_expr(lhs, chunk);
                    let jf = chunk.emit(Op::JumpIfFalse(0), span);
                    chunk.emit(Op::Pop, span);
                    self.compile_expr(rhs, chunk);
                    let jend = chunk.emit(Op::Jump(0), span);
                    let true_at = chunk.ops.len();
                    chunk.patch_jump(jf, true_at);
                    chunk.emit(Op::Pop, span);
                    chunk.emit(Op::LoadVar("true".to_string()), span);
                    let end = chunk.ops.len();
                    chunk.patch_jump(jend, end);
                }
                other => {
                    self.compile_expr(lhs, chunk);
                    self.compile_expr(rhs, chunk);
                    chunk.emit(Op::Binary(*other), span);
                }
            },
            ExprKind::Apply { func, arg } => {
                self.compile_expr(func, chunk);
                // Arguments are passed lazily as deferred thunks!
                let arg_chunk = self.compile_chunk(arg);
                chunk.emit(Op::MakeThunk(arg_chunk), arg.span);
                chunk.emit(Op::Call, span);
            }
            ExprKind::Lambda(lam) => {
                let param = match &lam.param {
                    ParamPattern::Ident(s) => ParamSpec::Ident(s.clone()),
                    ParamPattern::Attrs {
                        bind,
                        formals,
                        ellipsis,
                    } => {
                        let compiled_formals = formals
                            .iter()
                            .map(|f| {
                                let d = f.default.as_ref().map(|e| self.compile_chunk(e));
                                (f.name.clone(), d)
                            })
                            .collect();
                        ParamSpec::Attrs {
                            bind: bind.clone(),
                            formals: compiled_formals,
                            ellipsis: *ellipsis,
                        }
                    }
                };
                let body = self.compile_chunk(&lam.body);
                chunk.emit(Op::MakeLambda { param, body }, span);
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.compile_expr(cond, chunk);
                let jf = chunk.emit(Op::JumpIfFalse(0), span);
                chunk.emit(Op::Pop, span);
                self.compile_expr(then_expr, chunk);
                let jend = chunk.emit(Op::Jump(0), span);
                let else_at = chunk.ops.len();
                chunk.patch_jump(jf, else_at);
                chunk.emit(Op::Pop, span);
                self.compile_expr(else_expr, chunk);
                let end = chunk.ops.len();
                chunk.patch_jump(jend, end);
            }
            ExprKind::Assert { cond, body } => {
                self.compile_expr(cond, chunk);
                chunk.emit(Op::Assert, span);
                self.compile_expr(body, chunk);
            }
        }
    }

    fn compile_path(&mut self, path: &[AttrKey]) -> Vec<KeyPlan> {
        path.iter()
            .map(|k| match k {
                AttrKey::Static(s) => KeyPlan::Static(s.clone()),
                AttrKey::Dynamic(e) => KeyPlan::Dynamic(self.compile_chunk(e)),
            })
            .collect()
    }

    fn compile_bindings(&mut self, bindings: &[Binding]) -> (Vec<AttrPlan>, Vec<InheritPlan>) {
        let mut attrs = Vec::new();
        let mut inherits = Vec::new();
        for binding in bindings {
            match binding {
                Binding::Attr { path, value, span } => {
                    attrs.push(AttrPlan {
                        path: self.compile_path(path),
                        value: self.compile_chunk(value),
                        span: *span,
                    });
                }
                Binding::Inherit { from, names, span } => {
                    let from_chunk = from.as_deref().map(|e| self.compile_chunk(e));
                    let keys = names
                        .iter()
                        .map(|(k, _)| match k {
                            AttrKey::Static(s) => KeyPlan::Static(s.clone()),
                            AttrKey::Dynamic(e) => KeyPlan::Dynamic(self.compile_chunk(e)),
                        })
                        .collect();
                    inherits.push(InheritPlan {
                        from: from_chunk,
                        names: keys,
                        span: *span,
                    });
                }
            }
        }
        (attrs, inherits)
    }
}
