//! GAP expression language (`gapdsl`) parser, static type checker and deterministic evaluator.
//!
//! The normative grammar, typing rules and evaluation semantics live in
//! `docs/GAPDSL-GRAMMAR.md`. This crate uses the Rust standard library only so any
//! GAP tool or runtime can embed it without external dependencies.

use std::collections::BTreeMap;
use std::fmt;

/// Crate version, linked to `gap-versions.toml` and `VERSIONING.md`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum source byte length accepted by `parse`.
pub const MAX_SOURCE_LEN: usize = 8192;

/// Maximum token count accepted by `parse`.
pub const MAX_TOKENS: usize = 1024;

/// Maximum nesting depth for parenthesized expressions, unary chains and lists.
pub const MAX_DEPTH: usize = 64;

/// Source byte span `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// Binary operators in `gapdsl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

impl fmt::Display for BinaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Or => "||",
            Self::And => "&&",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::In => "in",
            Self::NotIn => "not in",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
        };
        f.write_str(s)
    }
}

/// Unary prefix operators in `gapdsl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
}

impl fmt::Display for UnaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Not => f.write_str("!"),
            Self::Neg => f.write_str("-"),
        }
    }
}

/// Abstract syntax tree for a `gapdsl` expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Null,
    /// Single identifier or dotted field path (`a` or `a.b.c`).
    Path(Vec<String>),
    List(Vec<Expr>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

/// Syntax error returned by the lexer or parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub span: Span,
    pub message: String,
}

impl ParseError {
    fn new(start: usize, end: usize, message: impl Into<String>) -> Self {
        Self {
            span: Span::new(start, end),
            message: message.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gapdsl parse error at {}..{}: {}",
            self.span.start, self.span.end, self.message
        )
    }
}

impl std::error::Error for ParseError {}

/// Static types of `gapdsl` expressions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Bool,
    Int,
    Float,
    Str,
    Null,
    List(Box<Type>),
    /// Unknown element type for an empty list literal `[]`.
    Any,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool => f.write_str("bool"),
            Self::Int => f.write_str("int"),
            Self::Float => f.write_str("float"),
            Self::Str => f.write_str("string"),
            Self::Null => f.write_str("null"),
            Self::List(inner) => write!(f, "list<{inner}>"),
            Self::Any => f.write_str("any"),
        }
    }
}

/// Static typing environment mapping dotted paths (e.g. `"domain"`, `"request.wrap"`) to types.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeEnv {
    bindings: BTreeMap<String, Type>,
}

impl TypeEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(&mut self, path: impl Into<String>, ty: Type) -> &mut Self {
        self.bindings.insert(path.into(), ty);
        self
    }

    pub fn get(&self, path: &str) -> Option<&Type> {
        self.bindings.get(path)
    }
}

/// Error returned by static type checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeError {
    pub message: String,
}

impl TypeError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gapdsl type error: {}", self.message)
    }
}

impl std::error::Error for TypeError {}

/// Runtime value in `gapdsl` evaluation.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Null,
    List(Vec<Value>),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Str(_) => "string",
            Self::Null => "null",
            Self::List(_) => "list",
        }
    }
}

/// Evaluation environment mapping dotted paths to runtime values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EvalContext {
    bindings: BTreeMap<String, Value>,
}

impl EvalContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(&mut self, path: impl Into<String>, value: Value) -> &mut Self {
        self.bindings.insert(path.into(), value);
        self
    }

    pub fn bind_bool(&mut self, path: impl Into<String>, value: bool) -> &mut Self {
        self.bind(path, Value::Bool(value))
    }

    pub fn bind_int(&mut self, path: impl Into<String>, value: i64) -> &mut Self {
        self.bind(path, Value::Int(value))
    }

    pub fn bind_str(&mut self, path: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.bind(path, Value::Str(value.into()))
    }

    pub fn get(&self, path: &str) -> Option<&Value> {
        self.bindings.get(path)
    }
}

/// Runtime evaluation error. Evaluation is deterministic and refuses unbound identifiers
/// and type mismatches instead of guessing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    UnboundIdentifier(String),
    TypeMismatch(String),
    DivisionByZero,
    IntegerOverflow,
    NonFiniteFloat,
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnboundIdentifier(name) => {
                write!(f, "gapdsl eval error: unbound identifier '{name}'")
            }
            Self::TypeMismatch(msg) => write!(f, "gapdsl eval error: {msg}"),
            Self::DivisionByZero => f.write_str("gapdsl eval error: division by zero"),
            Self::IntegerOverflow => f.write_str("gapdsl eval error: integer overflow"),
            Self::NonFiniteFloat => f.write_str("gapdsl eval error: non-finite float result"),
        }
    }
}

impl std::error::Error for EvalError {}

#[path = "gapdsl_parser.rs"]
mod parser;
pub use parser::*;

fn is_numeric(ty: &Type) -> bool {
    matches!(ty, Type::Int | Type::Float)
}

fn types_compatible(a: &Type, b: &Type) -> bool {
    if a == b || matches!(a, Type::Any) || matches!(b, Type::Any) {
        return true;
    }
    match (a, b) {
        (Type::List(x), Type::List(y)) => types_compatible(x, y),
        (Type::Int, Type::Float) | (Type::Float, Type::Int) => true,
        _ => false,
    }
}

/// Static type check of a parsed `gapdsl` expression against a type environment.
pub fn check_types(expr: &Expr, env: &TypeEnv) -> Result<Type, TypeError> {
    match expr {
        Expr::Bool(_) => Ok(Type::Bool),
        Expr::Int(_) => Ok(Type::Int),
        Expr::Float(_) => Ok(Type::Float),
        Expr::Str(_) => Ok(Type::Str),
        Expr::Null => Ok(Type::Null),
        Expr::Path(parts) => {
            let key = parts.join(".");
            env.get(&key)
                .cloned()
                .ok_or_else(|| TypeError::new(format!("unbound identifier '{key}'")))
        }
        Expr::List(items) => {
            let mut elem = Type::Any;
            for item in items {
                let t = check_types(item, env)?;
                if elem == Type::Any {
                    elem = t;
                } else if !types_compatible(&elem, &t) {
                    return Err(TypeError::new(format!(
                        "list elements have incompatible types '{elem}' and '{t}'"
                    )));
                } else if elem == Type::Int && t == Type::Float {
                    elem = Type::Float;
                }
            }
            Ok(Type::List(Box::new(elem)))
        }
        Expr::Unary { op, expr } => {
            let t = check_types(expr, env)?;
            match op {
                UnaryOp::Not => {
                    if t == Type::Bool {
                        Ok(Type::Bool)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '!' requires bool operand, found '{t}'"
                        )))
                    }
                }
                UnaryOp::Neg => {
                    if is_numeric(&t) {
                        Ok(t)
                    } else {
                        Err(TypeError::new(format!(
                            "unary '-' requires int or float operand, found '{t}'"
                        )))
                    }
                }
            }
        }
        Expr::Binary { op, left, right } => {
            let lt = check_types(left, env)?;
            let rt = check_types(right, env)?;
            match op {
                BinaryOp::And | BinaryOp::Or => {
                    if lt == Type::Bool && rt == Type::Bool {
                        Ok(Type::Bool)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '{op}' requires bool operands, found '{lt}' and '{rt}'"
                        )))
                    }
                }
                BinaryOp::Eq | BinaryOp::Ne => {
                    if lt == Type::Null || rt == Type::Null || types_compatible(&lt, &rt) {
                        Ok(Type::Bool)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '{op}' cannot compare '{lt}' and '{rt}'"
                        )))
                    }
                }
                BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                    if (is_numeric(&lt) && is_numeric(&rt)) || (lt == Type::Str && rt == Type::Str)
                    {
                        Ok(Type::Bool)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '{op}' requires numeric or string operands of matching kind, found '{lt}' and '{rt}'"
                        )))
                    }
                }
                BinaryOp::In | BinaryOp::NotIn => match &rt {
                    Type::List(elem) => {
                        if types_compatible(&lt, elem) {
                            Ok(Type::Bool)
                        } else {
                            Err(TypeError::new(format!(
                                "operator '{op}' cannot test '{lt}' in '{rt}'"
                            )))
                        }
                    }
                    Type::Str if lt == Type::Str => Ok(Type::Bool),
                    _ => Err(TypeError::new(format!(
                        "operator '{op}' requires a list or string on the right, found '{rt}'"
                    ))),
                },
                BinaryOp::Add => {
                    if lt == Type::Int && rt == Type::Int {
                        Ok(Type::Int)
                    } else if is_numeric(&lt) && is_numeric(&rt) {
                        Ok(Type::Float)
                    } else if lt == Type::Str && rt == Type::Str {
                        Ok(Type::Str)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '+' requires numeric or string operands, found '{lt}' and '{rt}'"
                        )))
                    }
                }
                BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                    if lt == Type::Int && rt == Type::Int {
                        Ok(Type::Int)
                    } else if is_numeric(&lt) && is_numeric(&rt) {
                        Ok(Type::Float)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '{op}' requires numeric operands, found '{lt}' and '{rt}'"
                        )))
                    }
                }
                BinaryOp::Rem => {
                    if lt == Type::Int && rt == Type::Int {
                        Ok(Type::Int)
                    } else {
                        Err(TypeError::new(format!(
                            "operator '%' requires int operands, found '{lt}' and '{rt}'"
                        )))
                    }
                }
            }
        }
    }
}

fn values_equal(a: &Value, b: &Value) -> Result<bool, EvalError> {
    match (a, b) {
        (Value::Null, Value::Null) => Ok(true),
        (Value::Null, _) | (_, Value::Null) => Ok(false),
        (Value::Bool(x), Value::Bool(y)) => Ok(x == y),
        (Value::Int(x), Value::Int(y)) => Ok(x == y),
        (Value::Float(x), Value::Float(y)) => Ok(x == y),
        (Value::Int(x), Value::Float(y)) => Ok((*x as f64) == *y),
        (Value::Float(x), Value::Int(y)) => Ok(*x == (*y as f64)),
        (Value::Str(x), Value::Str(y)) => Ok(x == y),
        (Value::List(xs), Value::List(ys)) => {
            if xs.len() != ys.len() {
                return Ok(false);
            }
            for (x, y) in xs.iter().zip(ys.iter()) {
                if !values_equal(x, y)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Err(EvalError::TypeMismatch(format!(
            "cannot compare {} and {}",
            a.type_name(),
            b.type_name()
        ))),
    }
}

fn compare_order(a: &Value, b: &Value) -> Result<std::cmp::Ordering, EvalError> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(x.cmp(y)),
        (Value::Float(x), Value::Float(y)) => x.partial_cmp(y).ok_or(EvalError::NonFiniteFloat),
        (Value::Int(x), Value::Float(y)) => {
            (*x as f64).partial_cmp(y).ok_or(EvalError::NonFiniteFloat)
        }
        (Value::Float(x), Value::Int(y)) => {
            x.partial_cmp(&(*y as f64)).ok_or(EvalError::NonFiniteFloat)
        }
        (Value::Str(x), Value::Str(y)) => Ok(x.cmp(y)),
        _ => Err(EvalError::TypeMismatch(format!(
            "cannot order {} and {}",
            a.type_name(),
            b.type_name()
        ))),
    }
}

fn eval_float_op(op: BinaryOp, x: f64, y: f64) -> Result<Value, EvalError> {
    let out = match op {
        BinaryOp::Add => x + y,
        BinaryOp::Sub => x - y,
        BinaryOp::Mul => x * y,
        BinaryOp::Div => {
            if y == 0.0 {
                return Err(EvalError::DivisionByZero);
            }
            x / y
        }
        _ => unreachable!(),
    };
    if !out.is_finite() {
        return Err(EvalError::NonFiniteFloat);
    }
    Ok(Value::Float(out))
}

/// Evaluate a parsed `gapdsl` expression against a runtime context.
pub fn evaluate(expr: &Expr, ctx: &EvalContext) -> Result<Value, EvalError> {
    match expr {
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(n) => Ok(Value::Int(*n)),
        Expr::Float(f) => Ok(Value::Float(*f)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Null => Ok(Value::Null),
        Expr::Path(parts) => {
            let key = parts.join(".");
            ctx.get(&key)
                .cloned()
                .ok_or(EvalError::UnboundIdentifier(key))
        }
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(evaluate(item, ctx)?);
            }
            Ok(Value::List(out))
        }
        Expr::Unary { op, expr } => {
            let v = evaluate(expr, ctx)?;
            match op {
                UnaryOp::Not => match v {
                    Value::Bool(b) => Ok(Value::Bool(!b)),
                    other => Err(EvalError::TypeMismatch(format!(
                        "operator '!' requires bool, found {}",
                        other.type_name()
                    ))),
                },
                UnaryOp::Neg => match v {
                    Value::Int(n) => n
                        .checked_neg()
                        .map(Value::Int)
                        .ok_or(EvalError::IntegerOverflow),
                    Value::Float(f) => Ok(Value::Float(-f)),
                    other => Err(EvalError::TypeMismatch(format!(
                        "unary '-' requires int or float, found {}",
                        other.type_name()
                    ))),
                },
            }
        }
        Expr::Binary { op, left, right } => match op {
            BinaryOp::And => match evaluate(left, ctx)? {
                Value::Bool(false) => Ok(Value::Bool(false)),
                Value::Bool(true) => match evaluate(right, ctx)? {
                    Value::Bool(b) => Ok(Value::Bool(b)),
                    other => Err(EvalError::TypeMismatch(format!(
                        "operator '&&' requires bool, found {}",
                        other.type_name()
                    ))),
                },
                other => Err(EvalError::TypeMismatch(format!(
                    "operator '&&' requires bool, found {}",
                    other.type_name()
                ))),
            },
            BinaryOp::Or => match evaluate(left, ctx)? {
                Value::Bool(true) => Ok(Value::Bool(true)),
                Value::Bool(false) => match evaluate(right, ctx)? {
                    Value::Bool(b) => Ok(Value::Bool(b)),
                    other => Err(EvalError::TypeMismatch(format!(
                        "operator '||' requires bool, found {}",
                        other.type_name()
                    ))),
                },
                other => Err(EvalError::TypeMismatch(format!(
                    "operator '||' requires bool, found {}",
                    other.type_name()
                ))),
            },
            BinaryOp::Eq => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                Ok(Value::Bool(values_equal(&l, &r)?))
            }
            BinaryOp::Ne => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                Ok(Value::Bool(!values_equal(&l, &r)?))
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                let ord = compare_order(&l, &r)?;
                let ok = match op {
                    BinaryOp::Lt => ord.is_lt(),
                    BinaryOp::Le => ord.is_le(),
                    BinaryOp::Gt => ord.is_gt(),
                    BinaryOp::Ge => ord.is_ge(),
                    _ => unreachable!(),
                };
                Ok(Value::Bool(ok))
            }
            BinaryOp::In | BinaryOp::NotIn => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                let found = match (&l, &r) {
                    (Value::Str(needle), Value::Str(haystack)) => {
                        haystack.contains(needle.as_str())
                    }
                    (_, Value::List(items)) => {
                        let mut hit = false;
                        for item in items {
                            if values_equal(&l, item)? {
                                hit = true;
                                break;
                            }
                        }
                        hit
                    }
                    _ => {
                        return Err(EvalError::TypeMismatch(format!(
                            "operator '{op}' requires list or string on the right, found {}",
                            r.type_name()
                        )));
                    }
                };
                Ok(Value::Bool(if matches!(op, BinaryOp::In) {
                    found
                } else {
                    !found
                }))
            }
            BinaryOp::Add => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                match (l, r) {
                    (Value::Int(x), Value::Int(y)) => x
                        .checked_add(y)
                        .map(Value::Int)
                        .ok_or(EvalError::IntegerOverflow),
                    (Value::Float(x), Value::Float(y)) => eval_float_op(BinaryOp::Add, x, y),
                    (Value::Int(x), Value::Float(y)) => eval_float_op(BinaryOp::Add, x as f64, y),
                    (Value::Float(x), Value::Int(y)) => eval_float_op(BinaryOp::Add, x, y as f64),
                    (Value::Str(mut x), Value::Str(y)) => {
                        x.push_str(&y);
                        Ok(Value::Str(x))
                    }
                    (a, b) => Err(EvalError::TypeMismatch(format!(
                        "operator '+' cannot add {} and {}",
                        a.type_name(),
                        b.type_name()
                    ))),
                }
            }
            BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                match (l, r) {
                    (Value::Int(x), Value::Int(y)) => match op {
                        BinaryOp::Sub => x
                            .checked_sub(y)
                            .map(Value::Int)
                            .ok_or(EvalError::IntegerOverflow),
                        BinaryOp::Mul => x
                            .checked_mul(y)
                            .map(Value::Int)
                            .ok_or(EvalError::IntegerOverflow),
                        BinaryOp::Div => {
                            if y == 0 {
                                Err(EvalError::DivisionByZero)
                            } else {
                                x.checked_div(y)
                                    .map(Value::Int)
                                    .ok_or(EvalError::IntegerOverflow)
                            }
                        }
                        _ => unreachable!(),
                    },
                    (Value::Float(x), Value::Float(y)) => eval_float_op(*op, x, y),
                    (Value::Int(x), Value::Float(y)) => eval_float_op(*op, x as f64, y),
                    (Value::Float(x), Value::Int(y)) => eval_float_op(*op, x, y as f64),
                    (a, b) => Err(EvalError::TypeMismatch(format!(
                        "operator '{op}' requires numeric operands, found {} and {}",
                        a.type_name(),
                        b.type_name()
                    ))),
                }
            }
            BinaryOp::Rem => {
                let l = evaluate(left, ctx)?;
                let r = evaluate(right, ctx)?;
                match (l, r) {
                    (Value::Int(x), Value::Int(y)) => {
                        if y == 0 {
                            Err(EvalError::DivisionByZero)
                        } else {
                            x.checked_rem(y)
                                .map(Value::Int)
                                .ok_or(EvalError::IntegerOverflow)
                        }
                    }
                    (a, b) => Err(EvalError::TypeMismatch(format!(
                        "operator '%' requires int operands, found {} and {}",
                        a.type_name(),
                        b.type_name()
                    ))),
                }
            }
        },
    }
}

/// Evaluate a parsed `gapdsl` expression and require a boolean result (for guards and invariants).
pub fn evaluate_bool(expr: &Expr, ctx: &EvalContext) -> Result<bool, EvalError> {
    match evaluate(expr, ctx)? {
        Value::Bool(b) => Ok(b),
        other => Err(EvalError::TypeMismatch(format!(
            "boolean guard or invariant required, found {}",
            other.type_name()
        ))),
    }
}
