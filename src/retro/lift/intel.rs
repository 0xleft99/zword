//! The MCS-51 active register bank is the PSW's RS1:RS0 selection in
//! internal RAM. Direct 80..ff addresses and indirect 80..ff addresses
//! therefore cannot be interchangeable, even in the same instruction.
use super::*;
const B: &str = "m51_b";
const SP: &str = "m51_sp";
const PSW: &str = "m51_psw";
const DPTR: &str = "m51_dptr";

fn dptr(k: &Known) -> Value {
    k.dptr().map_or_else(|| get(DPTR), |v| c(u64::from(v), 16))
}
fn direct(n: u8) -> Location {
    match n {
        0x81 => reg(SP),
        0x82 => slice(DPTR, 0, 8),
        0x83 => slice(DPTR, 8, 8),
        0xd0 => reg(PSW),
        0xe0 => reg(M51_A),
        0xf0 => reg(B),
        _ => mem(mcs51::direct_address(n)),
    }
}
fn internal(offset: Value) -> Location {
    at(bin(Add, c(mcs51::IDATA, 32), cast(offset, 32), 32))
}
fn rn(index: u8) -> Location {
    internal(b(Add, b(And, get(PSW), byte(0x18)), byte(index)))
}
fn location(pc: u16, i: Insn, k: &Known, arg: Operand) -> Option<Location> {
    Some(match arg {
        A => reg(M51_A),
        Dptr => reg(DPTR),
        Reg(n) => rn(n),
        Direct(n) => direct(n),
        _ if k.mcs_address(pc, i, arg).is_some() => mem(k.mcs_address(pc, i, arg)?),
        AtReg(n) if i.name != "movx" => internal(read(rn(n))),
        AtDptr => at(bin(Add, c(mcs51::XDATA, 32), cast(dptr(k), 32), 32)),
        AtADptr | AtAPc if i.name == "movc" => at(code_address(pc, i, k, arg)),
        _ => return None,
    })
}

fn code_address(pc: u16, i: Insn, k: &Known, arg: Operand) -> Value {
    let base = if arg == AtAPc {
        c(u64::from(pc.wrapping_add(u16::from(i.len))), 16)
    } else {
        dptr(k)
    };
    bin(Add, base, cast(get(M51_A), 16), 16)
}

fn carry() -> Value {
    bit(get(PSW), 7)
}

// The CPU supplies P from the accumulator every instruction cycle.
// Model that read directly, including a read of the whole PSW.
fn parity() -> Value {
    let mut value = get(M51_A);
    for shift in [4, 2, 1] {
        value = b(Xor, value.clone(), b(ShiftRight, value, byte(shift)));
    }
    cast(value, 1)
}
fn psw() -> Value {
    b(Or, b(And, get(PSW), byte(0xfe)), cast(parity(), 8))
}
fn read_bit(n: u8) -> Value {
    if n == 0xd0 {
        parity()
    } else {
        bit(read(direct(mcs51::bit_byte(n))), n & 7)
    }
}
fn write_bit(n: u8, value: Value) -> Effect {
    let loc = direct(mcs51::bit_byte(n));
    let shift = n & 7;
    let keep = b(And, read(loc.clone()), byte(!(1 << shift)));
    let new = b(ShiftLeft, cast(value, 8), byte(shift));
    write(loc, b(Or, keep, new))
}

fn flags(keep: u8, updates: &[(u8, Value)]) -> Effect {
    let mut value = b(And, get(PSW), byte(keep));
    for (shift, v) in updates {
        value = b(Or, value, b(ShiftLeft, cast(v.clone(), 8), byte(*shift)));
    }
    set(PSW, value)
}

fn source(pc: u16, i: Insn, k: &Known, arg: Operand) -> Option<Value> {
    Some(match arg {
        Imm(v) => byte(v),
        Word(v) => c(u64::from(v), 16),
        Carry => carry(),
        Bit(n) => read_bit(n),
        NotBit(n) => invert(read_bit(n)),
        Direct(0xd0) => psw(),
        _ => read(location(pc, i, k, arg)?),
    })
}

fn write_arg(pc: u16, i: Insn, k: &Known, arg: Operand, v: Value) -> Option<Effect> {
    Some(match arg {
        Carry => write_bit(0xd7, v),
        Bit(n) => write_bit(n, v),
        _ => write(location(pc, i, k, arg)?, v),
    })
}

/// The IR's guarded 32-bit quotient/remainder primitive is also valid
/// for zero-extended byte operands. With B zero, A and B are unknown
/// but OV and CY are both defined by the processor.
pub(super) fn divide() -> Vec<Effect> {
    let part = |remainder| {
        cast(
            Value::MipsDivide {
                left: Box::new(cast(get(M51_A), 32)),
                right: Box::new(cast(get(B), 32)),
                signed: false,
                remainder,
            },
            8,
        )
    };
    vec![
        set(M51_A, part(false)),
        set(B, part(true)),
        flags(0x7b, &[(2, test(Eq, get(B), byte(0)))]),
    ]
}

fn decimal_adjust() -> Vec<Effect> {
    // DA A adds 6 if AC or the low nibble is >9. The adjusted high
    // nibble needs 6 when the original byte exceeded 0x99 or CY was
    // set. This also retains the carry from 0xfa..0xff + 6.
    let a = get(M51_A);
    let low = bin(
        Or,
        bit(get(PSW), 6),
        test(Ltu, byte(9), b(And, a.clone(), byte(15))),
        1,
    );
    let high = bin(Or, carry(), test(Ltu, byte(0x99), a.clone()), 1);
    let corrected = b(Add, a, b(Multiply, byte(6), cast(low, 8)));
    let result = b(
        Add,
        corrected,
        b(Multiply, byte(0x60), cast(high.clone(), 8)),
    );
    vec![set(M51_A, result), write_bit(0xd7, high)]
}

pub(super) fn lift(pc: u16, i: Insn, k: &Known) -> Lifted {
    let [x, y, _] = i.operands;
    let src = |arg| source(pc, i, k, arg);
    let store = |arg, v| write_arg(pc, i, k, arg, v);
    let target = || i.target();
    let effects = match i.name {
        "mov" | "movx" | "movc" => vec![store(x, src(y)?)?],
        "inc" | "dec" | "djnz" => {
            let width = if x == Dptr { 16 } else { 8 };
            let result = bin(
                if i.name == "inc" { Add } else { Subtract },
                src(x)?,
                c(1, width),
                width,
            );
            let mut out = vec![store(x, result.clone())?];
            if i.name == "djnz" {
                out.push(branch(target()?, Ne, result, byte(0)));
            }
            out
        }
        "add" | "addc" | "subb" => {
            let input = if i.name == "add" { c(0, 1) } else { carry() };
            let result = arithmetic(get(M51_A), src(y)?, input, i.name == "subb");
            vec![
                set(M51_A, result.value),
                flags(
                    0x3b,
                    &[(7, result.carry), (6, result.aux), (2, result.overflow)],
                ),
            ]
        }
        "anl" | "orl" | "xrl" => {
            let op = match i.name {
                "anl" => And,
                "orl" => Or,
                _ => Xor,
            };
            vec![store(
                x,
                bin(op, src(x)?, src(y)?, if x == Carry { 1 } else { 8 }),
            )?]
        }
        "clr" | "setb" | "cpl" => {
            let width = if x == A { 8 } else { 1 };
            let result = match i.name {
                "clr" => c(0, width),
                "setb" => c(1, width),
                _ => bin(Xor, src(x)?, c((1 << width) - 1, width), width),
            };
            vec![store(x, result)?]
        }
        "rr" | "rl" | "swap" => {
            let op = if i.name == "rr" {
                RotateRight
            } else {
                RotateLeft
            };
            vec![set(
                M51_A,
                b(op, get(M51_A), byte(if i.name == "swap" { 4 } else { 1 })),
            )]
        }
        "rrc" | "rlc" => {
            let a = get(M51_A);
            let input = cast(carry(), 8);
            let left = i.name == "rlc";
            let result = if left {
                b(Or, b(ShiftLeft, a.clone(), byte(1)), input)
            } else {
                b(
                    Or,
                    b(ShiftRight, a.clone(), byte(1)),
                    b(ShiftLeft, input, byte(7)),
                )
            };
            vec![
                set(M51_A, result),
                write_bit(0xd7, bit(a, if left { 7 } else { 0 })),
            ]
        }
        "div" if k.b.is_some_and(|b| b != 0) => divide(),
        "div" => return partial(divide()),
        "da" => decimal_adjust(),
        "mul" => {
            let result = bin(Multiply, cast(get(M51_A), 16), cast(get(B), 16), 16);
            let high = cast(bin(ShiftRight, result.clone(), c(8, 16), 16), 8);
            vec![
                set(M51_A, cast(result, 8)),
                set(B, high.clone()),
                flags(0x7b, &[(2, test(Ne, high, byte(0)))]),
            ]
        }
        "xch" | "xchd" => {
            let a = get(M51_A);
            let other = src(y)?;
            if i.name == "xchd" {
                let merge = |hi, lo| b(Or, b(And, hi, byte(0xf0)), b(And, lo, byte(0xf)));
                vec![
                    set(M51_A, merge(a.clone(), other.clone())),
                    store(y, merge(other, a))?,
                ]
            } else if y == Direct(0xe0) {
                vec![Effect::Nop]
            } else {
                vec![set(M51_A, other), store(y, a)?]
            }
        }
        "jz" | "jnz" => vec![branch(
            target()?,
            if i.name == "jz" { Eq } else { Ne },
            get(M51_A),
            byte(0),
        )],
        "jc" | "jnc" => vec![bit_branch(target()?, carry(), i.name == "jc")],
        "jb" | "jnb" | "jbc" => {
            let mut out = Vec::new();
            if i.name == "jbc" {
                // Clearing a bit and branching both use its old value.
                // A conditional write to a device port may have side effects.
                out.push(store(x, c(0, 1))?);
            }
            out.push(bit_branch(target()?, src(x)?, i.name != "jnb"));
            if i.name == "jbc"
                && matches!(
                    x,
                    Bit(0x80..=0xcf | 0xd8..=0xdf | 0xe8..=0xef | 0xf8..=0xff)
                )
            {
                return partial(out);
            }
            out
        }
        "cjne" => {
            let lhs = src(x)?;
            let rhs = src(y)?;
            vec![
                write_bit(0xd7, test(Ltu, lhs.clone(), rhs.clone())),
                branch(target()?, Ne, lhs, rhs),
            ]
        }
        "jmp" => vec![indirect(code_address(pc, i, k, x))],
        "push" => {
            let next = b(Add, get(SP), byte(1));
            let value = if x == Direct(0x81) {
                next.clone()
            } else {
                src(x)?
            };
            vec![write(internal(next.clone()), value), set(SP, next)]
        }
        "pop" => {
            let mut out = vec![store(x, read(internal(get(SP))))?];
            if x != Direct(0x81) {
                out.push(set(SP, b(Subtract, get(SP), byte(1))));
            }
            out
        }
        "ret" | "reti" => {
            let lo = read(internal(b(Subtract, get(SP), byte(1))));
            let hi = read(internal(get(SP)));
            let out = vec![
                set(SP, b(Subtract, get(SP), byte(2))),
                Effect::RegisterReturn {
                    target: pair(lo, hi),
                },
            ];
            // RETI also changes state in the interrupt controller.
            if i.name == "reti" {
                return partial(out);
            }
            out
        }
        _ => return None,
    };
    exact(effects)
}
