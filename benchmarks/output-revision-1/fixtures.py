"""Small, deterministic ELF inputs. No assembler or downloaded executables."""
from struct import pack

# System V AMD64. Byte strings are intentional: an optimizer is free to turn
# the C expressions into entirely different instruction sequences.
FUNCTIONS = {
    # test edi,1; jne ret; mov rax,rsi; imul rax,rdi; ret
    "g2": "f7c701000000 7507 4889f0 480fafc7 c3",
    # div esi with EDX cleared, then a *64-bit* multiply of EDX or EAX.
    "mulr": "89f8 31d2 f7f6 4869c2467d171f c3",
    "mulq": "89f8 31d2 f7f6 4869c0467d171f c3",
    # Store a sign-extended short or a zero-extended 32-bit shift at p+8.
    "sgn": "85f6 7406 480fbf02 eb05 89f8 c1e007 48894208 b801000000 c3",
    # movapd xmm2,xmm0; addsd xmm0,xmm1; mulsd xmm1,xmm2; ret
    "mkdd": "660f28d0 f20f58c1 f20f59ca c3",
    "wide": "4889f8 48c1e820 c3",
}


# Equivalent instruction forms to the four reproductions in #107.
# Keep separate code fragments to isolate the form that loses its value.
ARM32 = {
    # cmp r1,#0 / ldrne r1,[r0] / cmpne r1,#0 / moveq ... / subne ...
    "countdown": "000051e3 00109015 00005113 0010a003 01104112 001080e5 0100a0e1 1eff2fe1",
    # conditional floating-point copy
    "clamp": "081090e5 000051e3 010a901d 000a811d 1eff2fe1",
    # indirect tail call via entry 11
    "forward": "002090e5 2c2092e5 12ff2fe1",
    # strd r2,r3,[r0] between two word stores
    "set_pair": "0010a0e3 081080e5 f020c0e1 0c1080e5 1eff2fe1",
}

# Static code only. The AArch64 return must include the second SVC in
# the first case, and exclude the unreachable ADD in the second.
ARM64 = {
    "twice": "881580d2 010000d4 881580d2 010000d4 001c0091 c0035fd6",
    "terminates": "a80b80d2 010000d4 001c0091 c0035fd6",
}

# R5900 leaf functions, including computation and memory transfers in delay slots.
# Each word is little-endian ELF data. No sample is executed.
R5900 = {
    name: "".join(pack("<I", word).hex() for word in words)
    for name, words in {
        "ee_add3": (0x00851021, 0x03E00008, 0x00461021),
        "ee_store": (0xAC850000, 0x03E00008, 0),
        "ee_load": (0x03E00008, 0x8C820004),
        "ee_sync_l": (0x8C820000, 0x0000000F, 0xACA20000, 0x03E00008, 0x24420001),
        "ee_sync_p": (0xAC850000, 0x0000040F, 0x03E00008, 0x8C820004),
        "ee_mul": (0x00851018, 0x03E00008, 0),
        "ee_hi": (0x00850019, 0x03E00008, 0x00001010),
        "ee_por": (0x708514A9, 0x03E00008, 0),
        "ee_div": (0x0085001A, 0x03E00008, 0x00001012),
        "ee_rem1": (0x7085001B, 0x03E00008, 0x70001010),
        "ee_madd": (0x70851000, 0x03E00008, 0),
        "ee_maddu1": (0x70851021, 0x03E00008, 0),
        "ee_maddu1_hi": (0x70850021, 0x03E00008, 0x70001010),
        # Same destination with reversed or repeated FP sources.
        "ee_fsub": (0x460E6001, 0x03E00008, 0),
        "ee_frev": (0x460C7001, 0x03E00008, 0),
        "ee_fdup": (0x03E00008, 0x460C6002),
        "ee_froot": (0x460C0004, 0x03E00008, 0),
        "ee_facc": (0x460E601A, 0x03E00008, 0x4612801C),
        "ee_fcopy": (0x44846000, 0x46006086, 0x03E00008, 0x44021000),
        "ee_fstatus": (0x460E6034, 0x03E00008, 0x4442F800),
        "ee_fboth": (0x24820002, 0x03E00008, 0x460E6001),
        "ee_trapadd": (0x00851020, 0x03E00008, 0),
        "ee_daddi": (0x03E00008, 0x6082FFFE),
        # c.lt.s, bc1t/likely, v0=9 in the slot. On a miss the likely
        # branch skips its slot. The ordinary miss is overwritten by 3.
        "ee_bc1t": (0x460E6034, 0x45010003, 0x24020009, 0x03E00008, 0x24020003,
                    0x03E00008, 0),
        "ee_bc1fl": (0x24020003, 0x460E6034, 0x45020001, 0x24020009,
                     0x03E00008, 0),
        "ee_beql": (0x24020003, 0x50800001, 0x24020009, 0x03E00008, 0),
        "ee_lwl": (0x88820003, 0x03E00008, 0x98820000),
        "ee_swr": (0xA8850002, 0x03E00008, 0xB885FFFF),
        "ee_ldr": (0x68820007, 0x03E00008, 0x6C820000),
        "ee_sdl": (0xB0850007, 0x03E00008, 0xB4850000),
        # The untaken path keeps POR's full 128 bits. A single scalar
        # write on the other path cannot narrow the merged result.
        "ee_mixed": (0x708514A9, 0x50800001, 0x24020009, 0x03E00008, 0),
        "ee_alias": (0x03E00008, 0x9842FFFE),
        "ee_discard": (0x03E00008, 0x88000003),
        "ee_nothing": (0x03E00008, 0),
    }.items()
}


# Separate image for the EE packed-integer checks. The encoded result
# normally sits in the JR delay slot. Shifts use the largest encoded count.
MMI = {
    "paddw": 0x70851008,
    "psubw": 0x70851048,
    "pcgtw": 0x70851088,
    "pmaxw": 0x708510C8,
    "paddh": 0x70851108,
    "psubh": 0x70851148,
    "pcgth": 0x70851188,
    "pmaxh": 0x708511C8,
    "paddb": 0x70851208,
    "psubb": 0x70851248,
    "pcgtb": 0x70851288,
    "paddsw": 0x70851408,
    "psubsw": 0x70851448,
    "pextlw": 0x70851488,
    "ppacw": 0x708514C8,
    "paddsh": 0x70851508,
    "psubsh": 0x70851548,
    "pextlh": 0x70851588,
    "ppach": 0x708515C8,
    "paddsb": 0x70851608,
    "psubsb": 0x70851648,
    "pextlb": 0x70851688,
    "ppacb": 0x708516C8,
    "pceqw": 0x708510A8,
    "pminw": 0x708510E8,
    "padsbh": 0x70851128,
    "pceqh": 0x708511A8,
    "pminh": 0x708511E8,
    "pceqb": 0x708512A8,
    "padduw": 0x70851428,
    "psubuw": 0x70851468,
    "pextuw": 0x708514A8,
    "padduh": 0x70851528,
    "psubuh": 0x70851568,
    "pextuh": 0x708515A8,
    "paddub": 0x70851628,
    "psubub": 0x70851668,
    "pextub": 0x708516A8,
    "qfsrv": 0x708516E8,
    "pinth": 0x70851289,
    "pcpyld": 0x70851389,
    "pinteh": 0x708512A9,
    "pcpyud": 0x708513A9,
    "plzcw": 0x70801004,
    "pabsw": 0x70051068,
    "pabsh": 0x70051168,
    "pexeh": 0x70051689,
    "pexch": 0x700516A9,
    "prevh": 0x700516C9,
    "pcpyh": 0x700516E9,
    "pext5": 0x70051788,
    "pexew": 0x70051789,
    "pexcw": 0x700517A9,
    "ppac5": 0x700517C8,
    "prot3w": 0x700517C9,
    "psllvw": 0x70851089,
    "psrlvw": 0x708510C9,
    "psravw": 0x708510E9,
    "psllh": 0x700517F4,
    "psrlh": 0x700517F6,
    "psrah": 0x700517F7,
    "psllw": 0x700517FC,
    "psrlw": 0x700517FE,
    "psraw": 0x700517FF,
}

ACCUMULATORS = {
    "ee_pmfhi": (0x70001209,),
    "ee_pmflo": (0x70001249,),
    "ee_pmfhl_lw": (0x70001030,),
    "ee_pmfhl_uw": (0x70001070,),
    "ee_pmfhl_slw": (0x700010B0,),
    "ee_pmfhl_lh": (0x700010F0,),
    "ee_pmfhl_sh": (0x70001130,),
    "ee_pmthi": (0x70800229, 0x70001209),
    "ee_pmtlo": (0x70800269, 0x70001249),
    "ee_pmthl_lw": (0x70800031, 0x70001030),
    "ee_pmaddw": (0x70851009,),
    "ee_pmsubw": (0x70851109,),
    "ee_pmultw": (0x70851309,),
    "ee_pmadduw": (0x70851029,),
    "ee_pmultuw": (0x70851329,),
    "ee_pmaddh": (0x70851409,),
    "ee_phmadh": (0x70851449,),
    "ee_pmsubh": (0x70851509,),
    "ee_phmsbh": (0x70851549,),
    "ee_pmulth": (0x70851709,),
    "ee_pdivw": (0x70850349, 0x70001209),
    "ee_pdivuw": (0x70850369, 0x70001249),
    "ee_pdivbw": (0x70850749, 0x70001070),
    "ee_implicit_hi": (0x70850309, 0x70001010),
    "ee_implicit_lo": (0x70840309, 0x00001012),
    "ee_implicit_zero": (0x70050309, 0x70001249),
    "ee_multiple": (0x70851309, 0x70003249, 0x0046102D),
}

def vu_fixtures():
    # VU0 macro instructions only. Include aliases, constant registers,
    # an old destination and the two opposite transfer directions.
    ret = 0x03E00008
    read = 0x48221000  # qmfc2 r2,vf2
    words = {
        "ee_vu_copy": (0xD881FFF0, ret, 0xF8A10020),
        "ee_vu_load": (0xD8820010, ret, read | 1),
        "ee_vu_store": (0x48A51001, ret, 0xF8820000),
        "ee_vu_from": (ret, read),
        "ee_vu_zero": (0x48A40001, ret, 0x48220000),
        "ee_vu_alias": (0x48A41000, 0x4B22133D, ret, read),
        "ee_vu_abs": (0x4BE209FD, ret, read),
        "ee_vu_masked": (0x4BC20B3C, ret, read),
        "ee_vu_signed": (0x48C40801, 0x4BE20BFD, ret, read),
        "ee_vu_field": (0x4A420BFC, ret, 0x48421001),
        "ee_vu_imm": (0x4A020432, ret, 0x48421000),
        "ee_vu_int": (0x48C40800, 0x48C51000, 0x4A0208F1, ret, 0x48421800),
        "ee_vu_live": (0x4A0208B0, ret, 0x48421000),
        "ee_vu_bits": (0x4A0208F4, 0x4A031135, ret, 0x48422000),
        "ee_vu_nop": (0x4A0002FF, ret, 0x24020007),
    }
    return {name: b"".join(pack("<I", w) for w in row).hex() for name, row in words.items()}


def vu_math_fixtures():
    ret = 0x03E00008
    read = 0x48221000  # qmfc2 r2,vf2
    words = {
        "ee_vu_add": (0x4BE308A8, ret, read),
        "ee_vu_sub": (0x4BE118AC, ret, read),
        "ee_vu_mul_x": (0x4BC62118, ret, 0x48222000),
        "ee_vu_add_zero": (0x4BE100A8, ret, read),
        "ee_vu_square": (0x4BE108AA, ret, read),
        "ee_vu_acc": (0x4BE30ABE, 0x4BE308A9, ret, read),
        "ee_vu_outer": (0x4BC30AFE, 0x4BC118AE, ret, read),
        "ee_vu_mac": (0x4BE30828, 0x4A0002FF, ret, 0x48428800),
        "ee_vu_status": (0x4BE30828, 0x4A0002FF, ret, 0x48428000),
        "ee_vu_ftoi": (0x4BE2097E, ret, read),
        "ee_vu_itof": (0x4BE2093D, ret, read),
        "ee_vu_min": (0x4BE308AF, ret, read),
        "ee_vu_max": (0x4B830893, ret, read),
        "ee_vu_mul_q": (0x48C4B000, 0x4BE0089C, ret, read),
        "ee_vu_max_i": (0x48C4A800, 0x4BE0089D, ret, read),
        "ee_vu_store_math": (0xD8810000, 0x4BE308AA, ret, 0xF8A20010),
    }
    return {name: b"".join(pack("<I", w) for w in row).hex() for name, row in words.items()}


def mmi_fixtures():
    rows = {"ee_" + name: (0x03E00008, word) for name, word in MMI.items()}
    for name, words in ACCUMULATORS.items():
        rows[name] = (*words[:-1], 0x03E00008, words[-1])
    rows.update(
        ee_funnel=(0x0498000B, 0x03E00008, 0x708516E8),
        ee_funnel_h=(0x04990007, 0x03E00008, 0x708516E8),
        ee_mmi_chain=(0x70853688, 0x700638B4, 0x03E00008, 0x70C71408),
        ee_mmi_alias=(0x70852428, 0x03E00008, 0x70851088),
        ee_mmi_zero=(0x70051688, 0x03E00008, 0x700217BC),
    )
    return {name: b"".join(pack("<I", w) for w in words).hex() for name, words in rows.items()}


# At 0x401000 the callee consumes both arguments, including its own
# delay-slot computation. JAL encodes that address as 0x00100400.
def ee_call_fixtures():
    prologue = (0x27BDFFF0, 0xFFBF0000)  # addiu sp,-16 / sd ra,0(sp)
    restore, ret, pop = 0xDFBF0000, 0x03E00008, 0x27BD0010
    jal, jalr = 0x0C100400, 0x0320F809
    words = {
        "ee_sum": (ret, 0x00851021),
        "ee_forward_args": (jal, 0),
        "ee_plus_seven": (jal, 0x24840007, restore, 0x24420004),
        "ee_add_both": (0x24840001, jal, 0x24A50007),
        "ee_two_calls": (jal, 0x24840007, 0x00402021, jal, 0x24050008),
        "ee_indirect": (jalr, 0x24840007, restore, 0x24420004),
        "ee_latched": (jalr, 0x24190007),
        "ee_pass_ra": (jal, 0x03E02021),
        "ee_slot_store": (jal, 0xAC850004),
        "ee_saved_low": (jal, 0x24900001, restore, 0x00501021),
        "ee_saved_high": (jal, 0x24900001, restore, 0x720014A9),
        "ee_result_high": (jal, 0, restore, 0x704014A9),
        "ee_broken_link": (jal, 0x241F0007),
    }
    out = {}
    for name, body in words.items():
        if name != "ee_sum":
            body = prologue + body + (() if restore in body else (restore,)) + (ret, pop)
        out[name] = "".join(pack("<I", word).hex() for word in body)
    return out


def elf(functions=FUNCTIONS, machine_id=62):
    """One load segment, one .text section, an ordinary static symbol table."""
    base, offset = 0x400000, 0x1000
    data = bytearray(offset)
    names = bytearray(b"\0")
    elf32 = machine_id in (8, 40)
    symbols = bytearray(16 if elf32 else 24)
    for name, code in functions.items():
        data += (b"\x90" if machine_id == 62 else b"\x00") * (-len(data) % 32)
        machine = bytes.fromhex(code)
        if elf32:
            symbols += pack("<IIIBBH", len(names), base + len(data), len(machine), 0x12, 0, 1)
        else:
            symbols += pack("<IBBHQQ", len(names), 0x12, 0, 1, base + len(data), len(machine))
        names += name.encode("ascii") + b"\0"
        data += machine
    size = len(data)
    data += bytes(-len(data) % 8)
    symoff = len(data)
    data += symbols
    stroff = len(data)
    data += names
    shstroff = len(data)
    shnames = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    data += shnames
    data += bytes(-len(data) % 8)
    shoff = len(data)
    data += bytes(40 if elf32 else 64)
    for key, ty, flags, addr, pos, length, link, info, align, entry in (
        (b".text", 1, 6, base + offset, offset, size - offset, 0, 0, 16, 0),
        (b".symtab", 2, 0, 0, symoff, len(symbols), 3, 1, 4 if elf32 else 8, 16 if elf32 else 24),
        (b".strtab", 3, 0, 0, stroff, len(names), 0, 0, 1, 0),
        (b".shstrtab", 3, 0, 0, shstroff, len(shnames), 0, 0, 1, 0),
    ):
        data += pack("<10I" if elf32 else "<IIQQQQIIQQ", shnames.index(key), ty, flags, addr, pos,
                     length, link, info, align, entry)
    if elf32:
        flags = 0x20924001 if machine_id == 8 else 0x5000000
        data[:52] = pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, machine_id, 1,
                         base + offset, 52, shoff, flags, 52, 32, 1, 40, 5, 4)
        data[52:84] = pack("<8I", 1, 0, base, base, size, size, 5, 4096)
        return data
    data[:64] = pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, machine_id, 1,
                     base + offset, 64, shoff, 0, 64, 56, 1, 64, 5, 4)
    data[64:120] = pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 4096)
    return data
