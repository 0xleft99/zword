use super::*;

const X: &str = "mos_x";
const Y: &str = "mos_y";
const SP: &str = "mos_sp";
const C: &str = "mos_c";
const Z: &str = "mos_z";
const I: &str = "mos_i";
const D: &str = "mos_d";
const V: &str = "mos_v";
const N: &str = "mos_n";
const FLAGS: [(&str, u8); 6] = [(C, 0), (Z, 1), (I, 2), (D, 3), (V, 6), (N, 7)];

fn zp(slot: u8, index: Option<&str>) -> Location {
    match index {
        Some(index) => at(cast(b(Add, get(index), byte(slot)), 16)),
        None => mem(u64::from(slot)),
    }
}

fn indexed(address: u16, index: &str) -> Value {
    bin(Add, c(u64::from(address), 16), cast(get(index), 16), 16)
}

fn location(arg: Operand, k: &Known) -> Option<Location> {
    if let Some(address) = k.mos_address(arg) {
        return Some(mem(address));
    }
    Some(match arg {
        A => reg(MOS_A),
        Zpx(n) => zp(n, Some(X)),
        Zpy(n) => zp(n, Some(Y)),
        AbsX(n) => at(indexed(n, X)),
        AbsY(n) => at(indexed(n, Y)),
        IndX(slot) | IndY(slot) | ZpInd(slot) => {
            let index = (arg == IndX(slot)).then_some(X);
            // Fetch the high byte separately. At zero-page byte ff the
            // second read comes from byte 00 even for a CMOS device.
            let pointer = pair(read(zp(slot, index)), read(zp(slot.wrapping_add(1), index)));
            at(if arg == IndY(slot) {
                bin(Add, pointer, cast(get(Y), 16), 16)
            } else {
                pointer
            })
        }
        _ => return None,
    })
}

fn source(arg: Operand, k: &Known) -> Option<Value> {
    Some(if let Imm(n) = arg {
        byte(n)
    } else {
        read(location(arg, k)?)
    })
}

fn nz(value: &Value) -> [Effect; 2] {
    [
        set(N, bit(value.clone(), 7)),
        set(Z, test(Eq, value.clone(), byte(0))),
    ]
}
fn update(dst: Location, value: Value) -> Vec<Effect> {
    let [n, z] = nz(&value);
    vec![write(dst, value), n, z]
}

fn stack(offset: u8) -> Location {
    let sp = if offset == 0 {
        get(SP)
    } else {
        b(Add, get(SP), byte(offset))
    };
    at(bin(Add, c(0x100, 16), cast(sp, 16), 16))
}

fn flags() -> Value {
    // A PHP copy has the unused bit and the break indicator set.
    FLAGS.iter().fold(byte(0x30), |acc, &(root, index)| {
        b(Or, acc, b(ShiftLeft, cast(get(root), 8), byte(index)))
    })
}

fn restore() -> Vec<Effect> {
    let value = read(stack(1));
    FLAGS
        .iter()
        .map(|&(root, index)| set(root, bit(value.clone(), index)))
        .collect()
}

fn flag_branch(i: Insn) -> Option<Effect> {
    let (root, when_set) = match i.name {
        "bne" => (Z, false),
        "beq" => (Z, true),
        "bcc" => (C, false),
        "bcs" => (C, true),
        "bpl" => (N, false),
        "bmi" => (N, true),
        "bvc" => (V, false),
        "bvs" => (V, true),
        _ => return None,
    };
    Some(bit_branch(i.target()?, get(root), when_set))
}

pub(super) fn lift(cpu: Cpu, i: Insn, k: &Known) -> Lifted {
    let name = i.name;
    let arg = i.operands[0];
    let operand = || source(arg, k);
    let dst = || location(arg, k);
    if let Some(branch) = flag_branch(i) {
        return exact(vec![branch]);
    }
    let effects = match name {
        "lda" | "ldx" | "ldy" => update(
            reg(match name {
                "ldx" => X,
                "ldy" => Y,
                _ => MOS_A,
            }),
            operand()?,
        ),
        "sta" | "stx" | "sty" | "stz" => vec![write(
            dst()?,
            match name {
                "sta" => get(MOS_A),
                "stx" => get(X),
                "sty" => get(Y),
                _ => byte(0),
            },
        )],
        "tax" | "tay" | "txa" | "tya" | "tsx" | "txs" => {
            if name == "txs" {
                return exact(vec![set(SP, get(X))]);
            }
            let (from, to) = match name {
                "tax" => (MOS_A, X),
                "tay" => (MOS_A, Y),
                "txa" => (X, MOS_A),
                "tya" => (Y, MOS_A),
                _ => (SP, X),
            };
            update(reg(to), get(from))
        }
        "inc" | "dec" | "inx" | "iny" | "dex" | "dey" => {
            let dst = match name {
                "inx" | "dex" => reg(X),
                "iny" | "dey" => reg(Y),
                _ => dst()?,
            };
            let op = if name.starts_with('i') { Add } else { Subtract };
            update(dst.clone(), b(op, read(dst), byte(1)))
        }
        "and" | "ora" | "eor" => {
            let op = match name {
                "and" => And,
                "ora" => Or,
                _ => Xor,
            };
            update(reg(MOS_A), b(op, get(MOS_A), operand()?))
        }
        "asl" | "lsr" | "rol" | "ror" => {
            let left = matches!(name, "asl" | "rol");
            let value = operand()?;
            let carry = bit(value.clone(), if left { 7 } else { 0 });
            let mut result = b(if left { ShiftLeft } else { ShiftRight }, value, byte(1));
            if matches!(name, "rol" | "ror") {
                let input = cast(get(C), 8);
                result = b(
                    Or,
                    result,
                    if left {
                        input
                    } else {
                        b(ShiftLeft, input, byte(7))
                    },
                );
            }
            let mut out = update(dst()?, result);
            out.push(set(C, carry));
            out
        }
        "cmp" | "cpx" | "cpy" => {
            let lhs = get(match name {
                "cpx" => X,
                "cpy" => Y,
                _ => MOS_A,
            });
            let rhs = operand()?;
            vec![
                set(C, test(Geu, lhs.clone(), rhs.clone())),
                set(Z, test(Eq, lhs.clone(), rhs.clone())),
                set(N, bit(b(Subtract, lhs, rhs), 7)),
            ]
        }
        "adc" | "sbc" if k.binary => {
            let sub = name == "sbc";
            let carry = if sub { invert(get(C)) } else { get(C) };
            let result = arithmetic(get(MOS_A), operand()?, carry, sub);
            let mut out = update(reg(MOS_A), result.value);
            out.extend([
                set(
                    C,
                    if sub {
                        invert(result.carry)
                    } else {
                        result.carry
                    },
                ),
                set(V, result.overflow),
            ]);
            out
        }
        "adc" | "sbc" => {
            // Keep D live. Use the complete addressing expression so
            // replay can check it against the instruction in isolation.
            return partial(vec![Effect::MosArithmetic {
                operand: source(arg, &Known::default())?,
                subtract: name == "sbc",
                cmos: cpu == Cpu::W65c02,
            }]);
        }
        "bit" | "tsb" | "trb" => {
            let old = operand()?;
            let mask = get(MOS_A);
            let mut out = vec![set(Z, test(Eq, b(And, old.clone(), mask.clone()), byte(0)))];
            if name == "bit" {
                if !matches!(arg, Imm(_)) {
                    out.extend([set(N, bit(old.clone(), 7)), set(V, bit(old, 6))]);
                }
            } else {
                out.push(write(
                    dst()?,
                    if name == "tsb" {
                        b(Or, old, mask)
                    } else {
                        b(And, old, b(Xor, mask, byte(0xff)))
                    },
                ));
            }
            out
        }
        n if n.starts_with("rmb") || n.starts_with("smb") => {
            let mask = 1u8 << (n.as_bytes()[3] - b'0');
            let new = if n.starts_with('s') {
                b(Or, operand()?, byte(mask))
            } else {
                b(And, operand()?, byte(!mask))
            };
            vec![write(dst()?, new)]
        }
        n if n.starts_with("bbr") || n.starts_with("bbs") => {
            let flag = bit(operand()?, n.as_bytes()[3] - b'0');
            vec![bit_branch(i.target()?, flag, n.starts_with("bbs"))]
        }
        "sec" | "clc" | "sei" | "cli" | "sed" | "cld" | "clv" => {
            let flag = match name {
                "sec" | "clc" => C,
                "sei" | "cli" => I,
                "clv" => V,
                _ => D,
            };
            vec![set(flag, c(u64::from(name.starts_with('s')), 1))]
        }
        "pha" | "phx" | "phy" | "php" => {
            let value = match name {
                "pha" => get(MOS_A),
                "phx" => get(X),
                "phy" => get(Y),
                _ => flags(),
            };
            vec![
                write(stack(0), value),
                set(SP, b(Subtract, get(SP), byte(1))),
            ]
        }
        "pla" | "plx" | "ply" | "plp" => {
            let mut out = if name == "plp" {
                restore()
            } else {
                update(
                    reg(match name {
                        "plx" => X,
                        "ply" => Y,
                        _ => MOS_A,
                    }),
                    read(stack(1)),
                )
            };
            out.push(set(SP, b(Add, get(SP), byte(1))));
            out
        }
        "rts" | "rti" => {
            let interrupt = name == "rti";
            let mut out = if interrupt { restore() } else { Vec::new() };
            let start = if interrupt { 2 } else { 1 };
            let address = pair(read(stack(start)), read(stack(start + 1)));
            let target = if interrupt {
                address
            } else {
                bin(Add, address, c(1, 16), 16)
            };
            out.push(set(SP, b(Add, get(SP), byte(start + 1))));
            out.push(Effect::RegisterReturn { target });
            out
        }
        "jmp" => {
            let address = match arg {
                Ind(pointer) => {
                    let next = if cpu == Cpu::Mos6502 && pointer & 0xff == 0xff {
                        pointer & 0xff00
                    } else {
                        pointer.wrapping_add(1)
                    };
                    pair(read(mem(u64::from(pointer))), read(mem(u64::from(next))))
                }
                AbsIndX(pointer) => pair(
                    read(at(indexed(pointer, X))),
                    read(at(indexed(pointer.wrapping_add(1), X))),
                ),
                _ => return None,
            };
            vec![indirect(address)]
        }
        _ => return None,
    };
    exact(effects)
}
