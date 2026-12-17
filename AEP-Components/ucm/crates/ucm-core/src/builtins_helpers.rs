use super::*;

pub(super) fn arity(name: &str, a: &[Ty], n: usize) -> Result<()> {
    if a.len() != n {
        return type_err(format!("{name} takes {n} arguments, got {}", a.len()));
    }
    Ok(())
}

pub(super) fn want_int(name: &str, t: &Ty) -> Result<()> {
    if *t == Ty::Int {
        Ok(())
    } else {
        type_err(format!("{name} needs int, got {}", t.name()))
    }
}

pub(super) fn want_exact(name: &str, t: &Ty) -> Result<()> {
    if t.is_exact_num() {
        Ok(())
    } else {
        type_err(format!("{name} needs an exact number, got {}", t.name()))
    }
}

pub(super) fn want_text(name: &str, t: &Ty) -> Result<Option<String>> {
    match t {
        Ty::Text(v) => Ok(v.clone()),
        other => type_err(format!("{name} needs text, got {}", other.name())),
    }
}

pub(super) fn lit_text(name: &str, t: &Ty) -> Result<String> {
    match want_text(name, t)? {
        Some(s) => Ok(s),
        None => type_err(format!("{name} needs a text literal here")),
    }
}

pub(super) fn elem(name: &str, t: &Ty) -> Result<Ty> {
    match t {
        Ty::Vector(e) => Ok((**e).clone()),
        other => type_err(format!("{name} needs a vector, got {}", other.name())),
    }
}

pub(super) fn want_mode(name: &str, t: &Ty) -> Result<()> {
    if let Some(m) = want_text(name, t)? {
        RoundMode::parse(&m)?;
    }
    Ok(())
}

pub(super) fn matrix_ty(name: &str, t: &Ty) -> Result<()> {
    let row = elem(name, t)?;
    if row == Ty::Empty {
        return Ok(());
    }
    let cell = elem(name, &row)?;
    if cell.is_exact_num() || cell == Ty::Empty {
        Ok(())
    } else {
        type_err(format!("{name} needs a matrix of exact numbers"))
    }
}

// Value helpers.

pub(super) fn rat(v: &Value) -> Result<Rat> {
    v.as_rat()
        .ok_or_else(|| UcmError::Type("expected an exact number".into()))
}

pub(super) fn int(v: &Value) -> Result<BigInt> {
    match v {
        Value::Int(i) => Ok(i.clone()),
        _ => type_err("expected int"),
    }
}

pub(super) fn small(v: &Value, what: &str) -> Result<i64> {
    int(v)?
        .to_i64()
        .ok_or_else(|| UcmError::Domain(format!("{what} out of range")))
}

pub(super) fn text(v: &Value) -> Result<String> {
    match v {
        Value::Text(t) => Ok(t.clone()),
        _ => type_err("expected text"),
    }
}

pub(super) fn vecv(v: &Value) -> Result<&Vec<Value>> {
    match v {
        Value::Vec(x) => Ok(x),
        _ => type_err("expected vector"),
    }
}

pub(super) fn scale_arg(v: &Value) -> Result<u32> {
    let s = small(v, "scale")?;
    if !(0..=crate::num::MAX_SCALE as i64).contains(&s) {
        return domain_err(format!("scale must be 0 to {}", crate::num::MAX_SCALE));
    }
    Ok(s as u32)
}

pub(super) fn mode_arg(v: &Value) -> Result<RoundMode> {
    RoundMode::parse(&text(v)?)
}

pub(super) fn f(v: &Value) -> Result<f64> {
    match v {
        Value::Float(x) => Ok(*x),
        other => other
            .as_rat()
            .map(|r| crate::num::rat_to_f64(&r))
            .ok_or_else(|| UcmError::Type("expected a number".into())),
    }
}

pub(super) fn add_all(ctx: &mut Ctx, items: &[Value]) -> Result<Value> {
    let mut acc = match items.first() {
        Some(v) => v.clone(),
        None => return Ok(Value::Int(BigInt::zero())),
    };
    for v in &items[1..] {
        ctx.budget.step()?;
        acc = crate::ops::apply(
            crate::ast::Op::Add,
            &[acc, v.clone()],
            ctx.float_mode,
            false,
            0,
        )?;
        ctx.budget.bits(acc.bits())?;
    }
    Ok(acc)
}

/// Rebuilds a value of the same kind from a rational.
pub(super) type Rebuild = Box<dyn Fn(Rat) -> Value>;

/// Split a numeric-like value into a rational and a constructor that rebuilds the same kind.
pub(super) fn scalar_parts(v: &Value) -> Result<(Rat, Rebuild)> {
    Ok(match v {
        Value::Money(r, c, _) => {
            let c = c.clone();
            (
                r.clone(),
                Box::new(move |x| Value::Money(x, c.clone(), None)),
            )
        }
        Value::Qty(r, d) => {
            let d = *d;
            (r.clone(), Box::new(move |x| qty(x, d)))
        }
        other => (rat(other)?, Box::new(Value::Rat)),
    })
}

pub(super) fn same_kind(items: &[Value]) -> Result<()> {
    if let Some(first) = items.first() {
        let ft = first.ty();
        for v in items {
            let ok = match (&ft, &v.ty()) {
                (a, b) if a.is_exact_num() && b.is_exact_num() => true,
                (a, b) => a == b,
            };
            if !ok {
                return type_err("vector items must share one kind");
            }
        }
    }
    Ok(())
}

pub(super) fn sorted_rats(items: &[Value]) -> Result<(Vec<Rat>, Rebuild)> {
    same_kind(items)?;
    let first = items
        .first()
        .ok_or_else(|| UcmError::Domain("empty vector".into()))?;
    let (_, mk) = scalar_parts(first)?;
    let mut rs = items
        .iter()
        .map(|v| scalar_parts(v).map(|p| p.0))
        .collect::<Result<Vec<_>>>()?;
    rs.sort();
    Ok((rs, mk))
}

pub(super) fn mean_rats(ctx: &mut Ctx, rs: &[Rat]) -> Result<Rat> {
    let n = Rat::from_integer(BigInt::from(rs.len()));
    let mut acc = Rat::zero();
    for (idx, b) in rs.iter().enumerate() {
        if (idx & 63) == 0 {
            ctx.budget.check_time()?;
        }
        acc += b;
        ctx.budget.bits(crate::num::rat_bits(&acc))?;
    }
    Ok(acc / n)
}

pub(super) fn variance(ctx: &mut Ctx, items: &[Value], sample: bool) -> Result<Rat> {
    let (rs, _) = sorted_rats(items)?;
    let n = rs.len();
    if n == 0 || (sample && n < 2) {
        return domain_err("not enough values for a variance");
    }
    let m = mean_rats(ctx, &rs)?;
    let mut ss = Rat::zero();
    for (idx, x) in rs.iter().enumerate() {
        if (idx & 63) == 0 {
            ctx.budget.check_time()?;
        }
        let d = x - &m;
        ss += &d * &d;
        ctx.budget.bits(crate::num::rat_bits(&ss))?;
    }
    Ok(ss / Rat::from_integer(BigInt::from(if sample { n - 1 } else { n })))
}

pub(super) fn var_ty(name: &str, a: &[Ty]) -> Result<Ty> {
    let e = elem(name, &a[0])?;
    match e {
        t if t.is_exact_num() || t == Ty::Empty => Ok(Ty::Rational),
        Ty::Money(_) => type_err(format!(
            "{name} of money has money squared units, use amount() first"
        )),
        Ty::Quantity(d) => Ok(qty_ty(crate::units::dim_scale(&d, 2)?)),
        t => type_err(format!("{name} needs numbers, got {}", t.name())),
    }
}

pub(super) fn var_wrap(items: &[Value], r: Rat) -> Result<Value> {
    match items.first() {
        Some(Value::Qty(_, d)) => Ok(qty(r, crate::units::dim_scale(d, 2)?)),
        _ => Ok(Value::Rat(r)),
    }
}

pub(super) fn summable(name: &str, t: &Ty) -> Result<Ty> {
    match t {
        Ty::Empty => Ok(Ty::Int),
        t if t.is_exact_num() => Ok(t.clone()),
        Ty::Money(_) | Ty::Quantity(_) | Ty::Interval => Ok(t.clone()),
        Ty::Float => Ok(Ty::Float),
        other => type_err(format!("{name} cannot add {}", other.name())),
    }
}

pub(super) fn meanable(name: &str, t: &Ty) -> Result<Ty> {
    match t {
        Ty::Empty => type_err(format!("{name} of an empty vector")),
        t if t.is_exact_num() => Ok(Ty::Rational),
        Ty::Money(_) | Ty::Quantity(_) => Ok(t.clone()),
        other => type_err(format!(
            "{name} needs numbers, money or quantities, got {}",
            other.name()
        )),
    }
}

pub(super) fn to_matrix(v: &Value) -> Result<Vec<Vec<Rat>>> {
    let rows = vecv(v)?;
    let m: Vec<Vec<Rat>> = rows
        .iter()
        .map(|r| vecv(r)?.iter().map(rat).collect::<Result<Vec<_>>>())
        .collect::<Result<Vec<_>>>()?;
    if let Some(w) = m.first().map(|r| r.len()) {
        if m.iter().any(|r| r.len() != w) {
            return domain_err("matrix rows differ in length");
        }
    }
    Ok(m)
}

pub(super) fn from_matrix(m: Vec<Vec<Rat>>) -> Value {
    Value::Vec(
        m.into_iter()
            .map(|r| Value::Vec(r.into_iter().map(Value::Rat).collect()))
            .collect(),
    )
}

/// Gauss-Jordan elimination over rationals. Returns (reduced matrix, rank, determinant sign and product).
pub(super) fn eliminate(
    ctx: &mut Ctx,
    mut m: Vec<Vec<Rat>>,
    cols: usize,
) -> Result<(Vec<Vec<Rat>>, usize, Rat)> {
    let rows = m.len();
    let mut det = Rat::one();
    let mut r = 0usize;
    for c in 0..cols {
        if r >= rows {
            break;
        }
        let width = m.first().map(|x| x.len()).unwrap_or(0);
        let work = (rows as u64).saturating_mul(width as u64);
        ctx.budget.charge(work)?;
        let Some(p) = (r..rows).find(|&i| !m[i][c].is_zero()) else {
            det = Rat::zero();
            continue;
        };
        if p != r {
            m.swap(p, r);
            det = -det;
        }
        let pv = m[r][c].clone();
        det *= &pv;
        for x in m[r].iter_mut() {
            *x = &*x / &pv;
        }
        for i in 0..rows {
            ctx.budget.check_time()?;
            if i != r && !m[i][c].is_zero() {
                let factor = m[i][c].clone();
                let pivot_row = m[r].clone();
                for (x, p) in m[i].iter_mut().zip(&pivot_row) {
                    *x = &*x - &factor * p;
                    ctx.budget.bits(crate::num::rat_bits(x))?;
                }
            }
        }
        for row in &m {
            for x in row {
                ctx.budget.bits(crate::num::rat_bits(x))?;
            }
        }
        r += 1;
    }
    if r < cols {
        det = Rat::zero();
    }
    Ok((m, r, det))
}

pub(super) fn square(m: &[Vec<Rat>]) -> Result<usize> {
    let n = m.len();
    if m.iter().any(|r| r.len() != n) {
        return domain_err("matrix must be square");
    }
    Ok(n)
}

/// Bound of the deterministic Miller-Rabin test with the first 12 primes as bases.
pub(super) const PRIME_LIMIT: &str = "318665857834031151167461";

pub(super) fn miller_rabin(n: &BigInt) -> Result<bool> {
    let two = BigInt::from(2);
    if *n < two {
        return Ok(false);
    }
    const SMALL: [u32; 13] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41];
    for p in SMALL {
        let bp = BigInt::from(p);
        if *n == bp {
            return Ok(true);
        }
        if (n % &bp).is_zero() {
            return Ok(false);
        }
    }
    // The first 12 primes as bases are deterministic below this bound (Sorenson and Webster 2015).
    // The code tests 13 bases, which is at least as strong.
    let limit: BigInt = PRIME_LIMIT
        .parse()
        .map_err(|_| UcmError::Domain("limit".into()))?;
    if *n >= limit {
        return domain_err(format!("is_prime is exact below {PRIME_LIMIT} only"));
    }
    let nm1 = n - BigInt::one();
    let mut d = nm1.clone();
    let mut s = 0u32;
    while d.is_even() {
        d /= &two;
        s += 1;
    }
    'outer: for a in SMALL {
        let mut x = BigInt::from(a).modpow(&d, n);
        if x.is_one() || x == nm1 {
            continue;
        }
        for _ in 1..s {
            x = x.modpow(&two, n);
            if x == nm1 {
                continue 'outer;
            }
        }
        return Ok(false);
    }
    Ok(true)
}

pub(super) fn round_value(
    budget: &mut Budget,
    v: &Value,
    scale: u32,
    mode: RoundMode,
) -> Result<Value> {
    Ok(match v {
        Value::Money(r, c, _) => Value::Money(
            round_to_scale_budgeted(r, scale, mode, budget)?.to_rat(),
            c.clone(),
            Some(scale),
        ),
        other => Value::Dec(round_to_scale_budgeted(&rat(other)?, scale, mode, budget)?),
    })
}

pub(super) fn float_fn(name: &'static str, a: &[Ty], n: usize) -> Result<Ty> {
    arity(name, a, n)?;
    for t in a {
        if !(matches!(t, Ty::Float) || t.is_exact_num()) {
            return type_err(format!("{name} needs numbers"));
        }
    }
    Ok(Ty::Float)
}

macro_rules! fl1 {
    ($name:literal, $f:expr, $doc:literal, $aliases:expr) => {
        Builtin {
            name: $name,
            category: "float",
            signature: concat!($name, "(x) -> float, only inside float { }"),
            doc: $doc,
            aliases: $aliases,
            example: concat!("float { ", $name, "(1/2) }"),
            float_only: true,
            ty: |_, a| float_fn($name, a, 1),
            run: |_, a| {
                let g: fn(f64) -> f64 = $f;
                Ok(Value::Float(g(f(&a[0])?)))
            },
        }
    };
}

pub(super) fn catalog_only_ty(_: &TyCtx, _: &[Ty]) -> Result<Ty> {
    type_err("handled by the checker")
}

pub(super) fn catalog_only_run(_: &mut Ctx, _: &[Value]) -> Result<Value> {
    type_err("handled by the evaluator")
}
