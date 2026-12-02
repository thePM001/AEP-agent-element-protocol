use super::*;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum TokenKind {
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    True,
    False,
    Null,
    And,
    Or,
    Not,
    In,
    EqEq,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    Bang,
    AmpAmp,
    PipePipe,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Token {
    kind: TokenKind,
    span: Span,
}

pub(super) fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

pub(super) fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

pub(super) fn tokenize(src: &str) -> Result<Vec<Token>, ParseError> {
    if src.len() > MAX_SOURCE_LEN {
        return Err(ParseError::new(
            MAX_SOURCE_LEN,
            src.len(),
            format!("expression exceeds {MAX_SOURCE_LEN} bytes"),
        ));
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_TOKENS {
            return Err(ParseError::new(
                i,
                i + 1,
                format!("expression exceeds {MAX_TOKENS} tokens"),
            ));
        }
        let start = i;
        match b {
            b'(' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    span: Span::new(start, i),
                });
            }
            b')' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    span: Span::new(start, i),
                });
            }
            b'[' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    span: Span::new(start, i),
                });
            }
            b']' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    span: Span::new(start, i),
                });
            }
            b',' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    span: Span::new(start, i),
                });
            }
            b'.' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    span: Span::new(start, i),
                });
            }
            b'+' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Plus,
                    span: Span::new(start, i),
                });
            }
            b'-' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    span: Span::new(start, i),
                });
            }
            b'*' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Star,
                    span: Span::new(start, i),
                });
            }
            b'/' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Slash,
                    span: Span::new(start, i),
                });
            }
            b'%' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Percent,
                    span: Span::new(start, i),
                });
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::EqEq,
                        span: Span::new(start, i),
                    });
                } else {
                    return Err(ParseError::new(
                        start,
                        start + 1,
                        "expected '==' for equality comparison",
                    ));
                }
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::BangEq,
                        span: Span::new(start, i),
                    });
                } else {
                    i += 1;
                    tokens.push(Token {
                        kind: TokenKind::Bang,
                        span: Span::new(start, i),
                    });
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::Le,
                        span: Span::new(start, i),
                    });
                } else {
                    i += 1;
                    tokens.push(Token {
                        kind: TokenKind::Lt,
                        span: Span::new(start, i),
                    });
                }
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::Ge,
                        span: Span::new(start, i),
                    });
                } else {
                    i += 1;
                    tokens.push(Token {
                        kind: TokenKind::Gt,
                        span: Span::new(start, i),
                    });
                }
            }
            b'&' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::AmpAmp,
                        span: Span::new(start, i),
                    });
                } else {
                    return Err(ParseError::new(
                        start,
                        start + 1,
                        "expected '&&' for logical conjunction",
                    ));
                }
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    i += 2;
                    tokens.push(Token {
                        kind: TokenKind::PipePipe,
                        span: Span::new(start, i),
                    });
                } else {
                    return Err(ParseError::new(
                        start,
                        start + 1,
                        "expected '||' for logical disjunction",
                    ));
                }
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut out = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    if ch as u32 == u32::from(quote) {
                        i += ch.len_utf8();
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err(ParseError::new(
                                start,
                                bytes.len(),
                                "unterminated escape sequence in string literal",
                            ));
                        }
                        let esc = bytes[i];
                        i += 1;
                        match esc {
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'\\' => out.push('\\'),
                            b'"' => out.push('"'),
                            b'\'' => out.push('\''),
                            other => {
                                return Err(ParseError::new(
                                    i - 2,
                                    i,
                                    format!("unknown escape sequence '\\{}'", char::from(other)),
                                ));
                            }
                        }
                    } else {
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(ParseError::new(
                        start,
                        bytes.len(),
                        "unterminated string literal",
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Str(out),
                    span: Span::new(start, i),
                });
            }
            b'0'..=b'9' => {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let mut is_float = false;
                if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                    is_float = true;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let raw = &src[start..i];
                if is_float {
                    let v: f64 = raw.parse().map_err(|_| {
                        ParseError::new(start, i, format!("invalid float literal '{raw}'"))
                    })?;
                    if !v.is_finite() {
                        return Err(ParseError::new(
                            start,
                            i,
                            format!("non-finite float literal '{raw}'"),
                        ));
                    }
                    tokens.push(Token {
                        kind: TokenKind::Float(v),
                        span: Span::new(start, i),
                    });
                } else {
                    let v: i64 = raw.parse().map_err(|_| {
                        ParseError::new(start, i, format!("invalid integer literal '{raw}'"))
                    })?;
                    tokens.push(Token {
                        kind: TokenKind::Int(v),
                        span: Span::new(start, i),
                    });
                }
            }
            _ if is_ident_start(b) => {
                i += 1;
                while i < bytes.len() && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                let word = &src[start..i];
                if word.ends_with('-') {
                    return Err(ParseError::new(
                        start,
                        i,
                        format!("identifier '{word}' cannot end with '-'"),
                    ));
                }
                let kind = match word {
                    "true" => TokenKind::True,
                    "false" => TokenKind::False,
                    "null" => TokenKind::Null,
                    "and" => TokenKind::And,
                    "or" => TokenKind::Or,
                    "not" => TokenKind::Not,
                    "in" => TokenKind::In,
                    _ => TokenKind::Ident(word.to_string()),
                };
                tokens.push(Token {
                    kind,
                    span: Span::new(start, i),
                });
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('\0');
                return Err(ParseError::new(
                    start,
                    start + ch.len_utf8(),
                    format!("unexpected character '{ch}'"),
                ));
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(bytes.len(), bytes.len()),
    });
    Ok(tokens)
}

pub(super) struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn peek_next(&self) -> Option<&Token> {
        self.tokens.get(self.pos + 1)
    }

    fn advance(&mut self) -> &Token {
        let tok = &self.tokens[self.pos];
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(ParseError::new(
                span.start,
                span.end,
                format!("expression nesting exceeds {MAX_DEPTH} levels"),
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::PipePipe | TokenKind::Or) {
            self.advance();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_equality()?;
        while matches!(self.peek().kind, TokenKind::AmpAmp | TokenKind::And) {
            self.advance();
            let right = self.parse_equality()?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_comparison()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::BangEq => BinaryOp::Ne,
                _ => break,
            };
            self.advance();
            let right = self.parse_comparison()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => {
                    self.advance();
                    BinaryOp::Lt
                }
                TokenKind::Le => {
                    self.advance();
                    BinaryOp::Le
                }
                TokenKind::Gt => {
                    self.advance();
                    BinaryOp::Gt
                }
                TokenKind::Ge => {
                    self.advance();
                    BinaryOp::Ge
                }
                TokenKind::In => {
                    self.advance();
                    BinaryOp::In
                }
                TokenKind::Not
                    if matches!(self.peek_next().map(|t| &t.kind), Some(TokenKind::In)) =>
                {
                    self.advance();
                    self.advance();
                    BinaryOp::NotIn
                }
                _ => break,
            };
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Rem,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        let span = self.peek().span;
        let op = match self.peek().kind {
            TokenKind::Bang | TokenKind::Not => Some(UnaryOp::Not),
            TokenKind::Minus => Some(UnaryOp::Neg),
            _ => None,
        };
        if let Some(op) = op {
            self.enter_depth(span)?;
            self.advance();
            let expr = self.parse_unary();
            self.leave_depth();
            return Ok(Expr::Unary {
                op,
                expr: Box::new(expr?),
            });
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::True => {
                self.advance();
                Ok(Expr::Bool(true))
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Bool(false))
            }
            TokenKind::Null => {
                self.advance();
                Ok(Expr::Null)
            }
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr::Int(n))
            }
            TokenKind::Float(f) => {
                self.advance();
                Ok(Expr::Float(f))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr::Str(s))
            }
            TokenKind::Ident(first) => {
                self.advance();
                let mut parts = vec![first];
                while matches!(self.peek().kind, TokenKind::Dot) {
                    let dot_span = self.peek().span;
                    self.advance();
                    match self.peek().kind.clone() {
                        TokenKind::Ident(seg) => {
                            self.advance();
                            parts.push(seg);
                        }
                        _ => {
                            return Err(ParseError::new(
                                dot_span.start,
                                self.peek().span.end,
                                "expected identifier after '.' in field path",
                            ));
                        }
                    }
                }
                Ok(Expr::Path(parts))
            }
            TokenKind::LParen => {
                self.enter_depth(tok.span)?;
                self.advance();
                let inner = self.parse_expr();
                self.leave_depth();
                let inner = inner?;
                if !matches!(self.peek().kind, TokenKind::RParen) {
                    return Err(ParseError::new(
                        self.peek().span.start,
                        self.peek().span.end,
                        "expected ')' to close grouped expression",
                    ));
                }
                self.advance();
                Ok(inner)
            }
            TokenKind::LBracket => {
                self.enter_depth(tok.span)?;
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek().kind, TokenKind::RBracket) {
                    loop {
                        let item = self.parse_expr();
                        match item {
                            Ok(e) => items.push(e),
                            Err(err) => {
                                self.leave_depth();
                                return Err(err);
                            }
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.advance();
                            if matches!(self.peek().kind, TokenKind::RBracket) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.leave_depth();
                if !matches!(self.peek().kind, TokenKind::RBracket) {
                    return Err(ParseError::new(
                        self.peek().span.start,
                        self.peek().span.end,
                        "expected ']' to close list literal",
                    ));
                }
                self.advance();
                Ok(Expr::List(items))
            }
            TokenKind::Eof => Err(ParseError::new(
                tok.span.start,
                tok.span.end,
                "unexpected end of expression",
            )),
            _ => Err(ParseError::new(
                tok.span.start,
                tok.span.end,
                "expected literal, identifier, list or '('",
            )),
        }
    }
}

/// Parse one `gapdsl` expression into its AST.
pub fn parse(src: &str) -> Result<Expr, ParseError> {
    if src.trim().is_empty() {
        return Err(ParseError::new(0, src.len(), "empty gapdsl expression"));
    }
    let tokens = tokenize(src)?;
    let mut parser = Parser::new(tokens);
    let expr = parser.parse_expr()?;
    let next = parser.peek();
    if !matches!(next.kind, TokenKind::Eof) {
        return Err(ParseError::new(
            next.span.start,
            next.span.end,
            "unexpected trailing token after expression",
        ));
    }
    Ok(expr)
}
