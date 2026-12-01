#![allow(
    clippy::cast_lossless,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::useless_format
)]

use crate::bounded::Bounded;
use crate::cpu::Uop;
use crate::generated_riscv_decoder::Op;
use crate::riscv_decoding::RiscvDecoder;

pub type Reg = Bounded<65>;
pub const ZEROREG: Reg = Reg::new(0);
pub const NODESTREG: Reg = Reg::new(64);

impl Reg {
    #[must_use]
    pub const fn is_x0_dest(self) -> bool { self.get() == 64 }
}

impl std::fmt::Display for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{}",
            [
                "x0", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
                "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10",
                "s11", "t3", "t4", "t5", "t6", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7",
                "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19",
                "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31",
                "",
            ][self.get() as usize]
        )
    }
}

fn decode_ci(_a: u64, insn: u32, op: Op) -> Uop {
    // CI-format compressed instructions (e.g. C.ADDI)
    let r = (insn >> 7) & 31; // [11:7]
    let raw_imm = (((insn >> 7) & 0x20) | ((insn >> 2) & 31)) as i32; // 6-bit imm
    let imm = (raw_imm << 26) >> 26; // sign-extend 6-bit to 32-bit

    Uop {
        op,
        rd: xd(r),
        rs1: x(r),
        imm,
        ..Uop::default()
    }
}

fn decode_cb(_a: u64, insn: u32, op: Op) -> Uop {
    // CB-format compressed instructions, C.BEQZ and C.BNEZ
    let r = (insn >> 7) & 7;
    let offset = (u32::from((insn & 0x1000) != 0) * 0xffff_fe00)
        | ((insn >> 4) & 0x100)
        | ((insn >> 7) & 0x18)
        | ((insn << 1) & 0xc0)
        | ((insn >> 2) & 6)
        | ((insn << 3) & 0x20);

    let imm2 = ((offset >> 6) & 0x40) | ((offset >> 5) & 0x3f);
    let imm1 = (offset & 0x1e) | ((offset >> 11) & 1);
    let insn32 = (imm2 << 25) | ((r + 8) << 15) | (imm1 << 7) | 0x63;

    let iword = insn32 as i32;
    let imm = iword >> 31 << 12
        | ((iword << 4) & 0x800)
        | ((iword >> 20) & 0x7e0)
        | ((iword >> 7) & 0x1e);

    Uop {
        op,
        rs1: x(r + 8),
        rs2: x(0),
        imm,
        ..Uop::default()
    }
}

fn decode_ci_shift(_a: u64, insn: u32, op: Op) -> Uop {
    let rd_rs1 = ((insn >> 7) & 7) + 8;
    let imm = ((insn >> 2) & 31) | (((insn >> 12) & 1) << 5);
    Uop {
        op,
        rd: xd(rd_rs1),
        rs1: x(rd_rs1),
        imm: imm as i32,
        ..Uop::default()
    }
}

fn decode_ca(_a: u64, insn: u32, op: Op) -> Uop {
    let rs1 = (insn >> 7) & 7;
    let rs2 = (insn >> 2) & 7;
    Uop {
        op,
        rd: xd(rs1 + 8),
        rs1: x(rs1 + 8),
        rs2: x(rs2 + 8),
        ..Uop::default()
    }
}

const fn sign_extend(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    (value as i32) << shift >> shift
}

/// Decoder context: which extensions decode.
///
/// `rva23` enables the RVA23 scalar extensions; `vector` enables V (and the
/// vector members of RVA23).  With `vector` clear every vector encoding
/// decodes to `Op::Unimp` (illegal instruction), which is exactly what a hart
/// without V does.
#[allow(clippy::struct_excessive_bools)] // one switch an extension
pub struct Decoder {
    pub rva23: bool,
    pub vector: bool,
    /// Zabha, the byte and halfword AMOs, and Zacas, amocas (RVA23 makes both
    /// optional)
    pub zabha: bool,
    pub zacas: bool,
}

impl RiscvDecoder for Decoder {
    type Context = Self;
    type Returns = Uop;

    fn c_unimp(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::CUnimp)
    }
    fn c_addi4spn(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        // C.ADDI4SPN
        let rd = ((insn >> 2) & 7) + 8;
        // imm[5:4|9:6|2|3] from insn[12:11|10:7|6|5]
        let imm = (((insn >> 11) & 3) << 4)
            | (((insn >> 7) & 15) << 6)
            | (((insn >> 6) & 1) << 2)
            | (((insn >> 5) & 1) << 3);

        if imm == 0 {
            return decode_exceptional(a, insn, Op::CUnimp); // imm=0 is reserved/illegal
        }
        Uop {
            op: Op::CAddi4spn,
            rd: xd(rd),
            rs1: x(2), // base is sp
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_fld(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = ((insn >> 2) & 7) + 8;
        let rs1 = ((insn >> 7) & 7) + 8;
        let imm = (((insn >> 5) & 3) << 6) | (((insn >> 10) & 7) << 3);

        Uop {
            op: Op::CFld,
            rd: f(rd),
            rs1: x(rs1),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_fldsp(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let imm = (((insn >> 2) & 7) << 6) | (((insn >> 5) & 3) << 3) | (((insn >> 12) & 1) << 5);
        Uop {
            op: Op::CFldsp,
            rd: f(rd),
            rs1: x(2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_lw(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = xd(((insn >> 2) & 7) + 8);
        let rs1 = x(((insn >> 7) & 7) + 8);
        let imm = (((insn >> 5) & 1) << 6) | (((insn >> 6) & 1) << 2) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CLw,
            rd,
            rs1,
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_ld(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = xd(((insn >> 2) & 7) + 8);
        let rs1 = x(((insn >> 7) & 7) + 8);
        let imm = (((insn >> 5) & 3) << 6) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CLd,
            rd,
            rs1,
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_fsd(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = ((insn >> 2) & 7) + 8;
        let rs1 = ((insn >> 7) & 7) + 8;
        let imm = (((insn >> 5) & 3) << 6) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CFsd,
            rs1: x(rs1),
            rs2: f(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_sw(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = ((insn >> 2) & 7) + 8;
        let rs1 = ((insn >> 7) & 7) + 8;
        let imm = (((insn >> 5) & 1) << 6) | (((insn >> 6) & 1) << 2) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CSw,
            rs1: x(rs1),
            rs2: x(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_sd(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = ((insn >> 2) & 7) + 8;
        let rs1 = ((insn >> 7) & 7) + 8;
        let imm = (((insn >> 5) & 3) << 6) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CSd,
            rs1: x(rs1),
            rs2: x(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_nop(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ci(a, insn, Op::CNop) }
    fn c_addi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ci(a, insn, Op::CAddi) }
    fn c_addiw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        if insn & (31 << 7) == 0 {
            // C.ADDIW is valid only when rd ≠ 0
            return decode_exceptional(a, insn, Op::CUnimp);
        }
        decode_ci(a, insn, Op::CAddiw)
    }
    fn c_li(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let imm = ((insn >> 2) & 31) | (((insn >> 12) & 1) << 5);
        let imm = sign_extend(imm, 6);
        Uop {
            op: Op::CLi,
            rd: xd(rd),
            imm,
            ..Uop::default()
        }
    }

    fn c_addi16sp(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let imm = (((insn >> 2) & 1) << 5)
            | (((insn >> 3) & 3) << 7)
            | (((insn >> 5) & 1) << 6)
            | (((insn >> 6) & 1) << 4)
            | (((insn >> 12) & 1) << 9);
        let imm = sign_extend(imm, 10);
        if imm == 0 {
            return decode_exceptional(a, insn, Op::CUnimp);
        }
        Uop {
            op: Op::CAddi16sp,
            rd: xd(2), // sp is x2
            rs1: x(2),
            imm,
            ..Uop::default()
        }
    }

    fn c_lui(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let imm = ((insn >> 2) & 31) | (((insn >> 12) & 1) << 5);
        let imm = sign_extend(imm, 6) << 12;
        if rd == 2 || imm == 0 {
            // Note, rd = x0 isn't a valid c.lui, but a hint
            return decode_exceptional(a, insn, Op::CUnimp);
        }
        Uop {
            op: Op::CLui,
            rd: xd(rd),
            imm,
            ..Uop::default()
        }
    }

    fn c_srli(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_ci_shift(a, insn, Op::CSrli)
    }
    fn c_srai(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_ci_shift(a, insn, Op::CSrai)
    }
    fn c_andi(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let r = (insn >> 7) & 7;
        let imm = ((insn >> 7) & 0x20) | ((insn >> 2) & 31);
        Uop {
            op: Op::CAndi,
            rd: xd(r + 8),
            rs1: x(r + 8),
            imm: sign_extend(imm, 6),
            ..Uop::default()
        }
    }
    fn c_sub(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::CSub) }
    fn c_xor(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::CXor) }
    fn c_or(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::COr) }
    fn c_and(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::CAnd) }
    fn c_subw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::CSubw) }
    fn c_addw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_ca(a, insn, Op::CAddw) }

    fn c_j(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let imm = (((insn >> 2) & 1) << 5)
            | (((insn >> 3) & 7) << 1)
            | (((insn >> 6) & 1) << 7)
            | (((insn >> 7) & 1) << 6)
            | (((insn >> 8) & 1) << 10)
            | (((insn >> 9) & 3) << 8)
            | (((insn >> 11) & 1) << 4)
            | (((insn >> 12) & 1) << 11);
        let imm = sign_extend(imm, 12);
        Uop {
            op: Op::CJ,
            imm,
            ..Uop::default()
        }
    }

    fn c_beqz(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_cb(a, insn, Op::CBeqz) }
    fn c_bnez(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_cb(a, insn, Op::CBnez) }
    fn c_slli(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let imm = ((insn >> 2) & 31) | (((insn >> 12) & 1) << 5);
        // if rd == 0 {return decode_exceptional(a, insn, Op::CUnimp);}
        // XXX As far as I read the spec 0x0002 is an illegal instruction.  TBD!
        Uop {
            op: Op::CSlli,
            rd: xd(rd),
            rs1: x(rd),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_lwsp(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let imm = (((insn >> 2) & 3) << 6) | (((insn >> 4) & 7) << 2) | (((insn >> 12) & 1) << 5);
        if rd == 0 {
            // C.LWSP is valid only when rd ≠ 0
            return decode_exceptional(a, insn, Op::CUnimp);
        }

        Uop {
            op: Op::CLwsp,
            rd: xd(rd),
            rs1: x(2),
            imm: imm as i32,
            ..Uop::default()
        }
    }
    fn c_ldsp(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;

        let imm = (((insn >> 2) & 7) << 6) | (((insn >> 5) & 3) << 3) | (((insn >> 12) & 1) << 5);

        if rd == 0 {
            // C.LDSP is valid only when rd ≠ 0
            return decode_exceptional(a, insn, Op::CUnimp);
        }

        Uop {
            op: Op::CLdsp,
            rd: xd(rd),
            rs1: x(2),
            rs2: x(0),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_jr(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs1 = (insn >> 7) & 31;
        let rs2 = (insn >> 2) & 31;
        let funct1 = (insn >> 12) & 1;

        debug_assert_eq!(funct1, 0);
        debug_assert_eq!(rs2, 0);

        if rs1 == 0 {
            return decode_exceptional(a, insn, Op::CUnimp);
        }
        Uop {
            op: Op::CJr,
            rs1: x(rs1),
            ..Uop::default()
        }
    }

    fn c_jalr(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs1 = (insn >> 7) & 31;
        let rs2 = (insn >> 2) & 31;
        let funct1 = (insn >> 12) & 1;

        debug_assert_eq!(funct1, 1);
        debug_assert_eq!(rs2, 0);
        debug_assert_ne!(rs1, 0);
        Uop {
            op: Op::CJalr,
            rd: xd(1),
            rs1: x(rs1),
            ..Uop::default()
        }
    }

    fn c_mv(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rd = (insn >> 7) & 31;
        let rs2 = (insn >> 2) & 31;
        Uop {
            op: Op::CMv,
            rd: xd(rd),
            rs1: x(0),
            rs2: x(rs2),
            ..Uop::default()
        }
    }

    fn c_ebreak(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::CEbreak)
    }

    fn c_add(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs1 = (insn >> 7) & 31;
        let rs2 = (insn >> 2) & 31;

        Uop {
            op: Op::CAdd,
            rd: xd(rs1),
            rs1: x(rs1),
            rs2: x(rs2),
            ..Uop::default()
        }
    }

    fn c_fsdsp(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = (insn >> 2) & 31;
        let imm = (((insn >> 7) & 7) << 6) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CFsdsp,
            rs1: x(2),
            rs2: f(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_swsp(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = (insn >> 2) & 31;
        let imm = (((insn >> 7) & 3) << 6) | (((insn >> 9) & 0xF) << 2);
        Uop {
            op: Op::CSwsp,
            rs1: x(2),
            rs2: x(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn c_sdsp(_a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        let rs2 = (insn >> 2) & 31;
        let imm = (((insn >> 7) & 7) << 6) | (((insn >> 10) & 7) << 3);
        Uop {
            op: Op::CSdsp,
            rs1: x(2),
            rs2: x(rs2),
            imm: imm as i32,
            ..Uop::default()
        }
    }

    fn lui(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_u(a, insn, Op::Lui) }
    fn auipc(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_auipc(a, insn, Op::Auipc) }
    fn jal(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_j(a, insn, Op::Jal) }
    fn jalr(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Jalr) }
    fn beq(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Beq) }
    fn bne(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Bne) }
    fn blt(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Blt) }
    fn bge(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Bge) }
    fn bltu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Bltu) }
    fn bgeu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_b(a, insn, Op::Bgeu) }
    fn lb(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lb) }
    fn lh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lh) }
    fn lw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lw) }
    fn lbu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lbu) }
    fn lhu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lhu) }
    fn sb(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s(a, insn, Op::Sb) }
    fn sh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s(a, insn, Op::Sh) }
    fn sw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s(a, insn, Op::Sw) }
    fn addi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Addi) }
    fn slti(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Slti) }
    fn sltiu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Sltiu) }
    fn xori(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Xori) }
    fn ori(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Ori) }
    fn andi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Andi) }
    fn add(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Add) }
    fn sub(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sub) }
    fn sll(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sll) }
    fn slt(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Slt) }
    fn sltu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sltu) }
    fn xor(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Xor) }
    fn srl(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Srl) }
    fn sra(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sra) }
    fn or(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Or) }
    fn and(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::And) }
    fn fence(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::Fence)
    }
    fn fence_tso(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::FenceTso)
    }
    fn ecall(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::Ecall)
    }
    fn ebreak(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::Ebreak)
    }
    fn lwu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Lwu) }
    fn ld(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Ld) }
    fn sd(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s(a, insn, Op::Sd) }
    fn slli(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_shift(a, insn, Op::Slli) }
    fn srli(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_shift(a, insn, Op::Srli) }
    fn srai(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_shift(a, insn, Op::Srai) }
    fn addiw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Addiw) }
    fn slliw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Slliw)
    }
    fn srliw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Srliw)
    }
    fn sraiw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Sraiw)
    }
    fn addw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Addw) }
    fn subw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Subw) }
    fn sllw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sllw) }
    fn srlw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Srlw) }
    fn sraw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sraw) }
    fn fence_i(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_empty(a, insn, Op::FenceI)
    }
    fn csrrw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csr(a, insn, Op::Csrrw) }
    fn csrrs(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csr(a, insn, Op::Csrrs) }
    fn csrrc(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csr(a, insn, Op::Csrrc) }
    fn csrrwi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csri(a, insn, Op::Csrrwi) }
    fn csrrsi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csri(a, insn, Op::Csrrsi) }
    fn csrrci(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_csri(a, insn, Op::Csrrci) }
    fn mul(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Mul) }
    fn mulh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Mulh) }
    fn mulhsu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Mulhsu) }
    fn mulhu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Mulhu) }
    fn div(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Div) }
    fn divu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Divu) }
    fn rem(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Rem) }
    fn remu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Remu) }
    fn mulw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Mulw) }
    fn divw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Divw) }
    fn divuw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Divuw) }
    fn remw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Remw) }
    fn remuw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Remuw) }
    fn lr_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::LrW) }
    fn sc_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::ScW) }
    fn amoswap_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmoswapW)
    }
    fn amoadd_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoaddW) }
    fn amoxor_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoxorW) }
    fn amoand_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoandW) }
    fn amoor_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoorW) }
    fn amomin_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmominW) }
    fn amomax_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmomaxW) }
    fn amominu_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmominuW)
    }
    fn amomaxu_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmomaxuW)
    }
    fn lr_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::LrD) }
    fn sc_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::ScD) }
    fn amoswap_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmoswapD)
    }
    fn amoadd_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoaddD) }
    fn amoxor_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoxorD) }
    fn amoand_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoandD) }
    fn amoor_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmoorD) }
    fn amomin_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmominD) }
    fn amomax_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AmomaxD) }
    fn amominu_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmominuD)
    }
    fn amomaxu_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::AmomaxuD)
    }
    fn flw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i_fx(a, insn, Op::Flw) }
    fn fsw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s_xf(a, insn, Op::Fsw) }
    fn fmadd_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FmaddS)
    }
    fn fmsub_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FmsubS)
    }
    fn fnmsub_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FnmsubS)
    }
    fn fnmadd_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FnmaddS)
    }
    fn fadd_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FaddS) }
    fn fsub_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FsubS) }
    fn fmul_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FmulS) }
    fn fdiv_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FdivS) }
    fn fsqrt_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsqrtS)
    }
    fn fsgnj_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjS)
    }
    fn fsgnjn_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjnS)
    }
    fn fsgnjx_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjxS)
    }
    fn fmin_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FminS) }
    fn fmax_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FmaxS) }
    fn fcvt_w_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtWS)
    }
    fn fcvt_wu_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtWuS)
    }
    fn fmv_x_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xf(a, insn, Op::FmvXW) }
    fn feq_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FeqS) }
    fn flt_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FltS) }
    fn fle_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FleS) }
    fn fclass_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FclassS)
    }
    fn fcvt_s_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtSW)
    }
    fn fcvt_s_wu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtSWu)
    }
    fn fmv_w_x(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fx(a, insn, Op::FmvWX) }
    fn fcvt_l_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtLS)
    }
    fn fcvt_lu_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtLuS)
    }
    fn fcvt_s_l(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtSL)
    }
    fn fcvt_s_lu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtSLu)
    }
    fn fld(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i_fx(a, insn, Op::Fld) }
    fn fsd(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s_xf(a, insn, Op::Fsd) }
    fn fmadd_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FmaddD)
    }
    fn fmsub_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FmsubD)
    }
    fn fnmsub_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FnmsubD)
    }
    fn fnmadd_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r2_ffff(a, insn, Op::FnmaddD)
    }
    fn fadd_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FaddD) }
    fn fsub_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FsubD) }
    fn fmul_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FmulD) }
    fn fdiv_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FdivD) }
    fn fsqrt_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsqrtD)
    }
    fn fsgnj_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjD)
    }
    fn fsgnjn_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjnD)
    }
    fn fsgnjx_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FsgnjxD)
    }
    fn fmin_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FminD) }
    fn fmax_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fff(a, insn, Op::FmaxD) }
    fn fcvt_s_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtSD)
    }
    fn fcvt_d_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtDS)
    }
    fn feq_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FeqD) }
    fn flt_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FltD) }
    fn fle_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xff(a, insn, Op::FleD) }
    fn fclass_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FclassD)
    }
    fn fcvt_w_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtWD)
    }
    fn fcvt_wu_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtWuD)
    }
    fn fcvt_d_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtDW)
    }
    fn fcvt_d_wu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtDWu)
    }
    fn fcvt_l_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtLD)
    }
    fn fcvt_lu_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_xf(a, insn, Op::FcvtLuD)
    }
    fn fmv_x_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xf(a, insn, Op::FmvXD) }
    fn fcvt_d_l(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtDL)
    }
    fn fcvt_d_lu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fx(a, insn, Op::FcvtDLu)
    }
    fn fmv_d_x(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fx(a, insn, Op::FmvDX) }
    fn dret(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::Dret)
    }
    fn mret(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::Mret)
    }
    fn sret(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_exceptional(a, insn, Op::Sret)
    }
    fn sfence_vma(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::SfenceVma)
    }
    fn sinval_vma(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::SinvalVma)
    }
    fn sfence_w_inval(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::SfenceWInval)
    }
    fn sfence_inval_ir(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::SfenceInvalIr)
    }
    fn wfi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_serialized(a, insn, Op::Wfi) }
    fn add_uw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::AddUw) }
    fn sh1add(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sh1add) }
    fn sh1add_uw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::Sh1addUw)
    }
    fn sh2add(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sh2add) }
    fn sh2add_uw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::Sh2addUw)
    }
    fn sh3add(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Sh3add) }
    fn sh3add_uw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::Sh3addUw)
    }
    fn slli_uw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::SlliUw)
    }
    fn czero_eqz(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::CzeroEqz)
    }
    fn czero_nez(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r(a, insn, Op::CzeroNez)
    }
    fn andn(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Andn) }
    fn orn(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Orn) }
    fn xnor(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Xnor) }
    fn clz(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Clz) }
    fn clzw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Clzw) }
    fn ctz(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Ctz) }
    fn ctzw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Ctzw) }
    fn cpop(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Cpop) }
    fn cpopw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Cpopw) }
    fn max(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Max) }
    fn maxu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Maxu) }
    fn min(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Min) }
    fn minu(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Minu) }
    fn orc_b(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::OrcB) }
    fn rev8(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::Rev8) }
    fn rol(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Rol) }
    fn rolw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Rolw) }
    fn ror(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Ror) }
    fn rori(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_shift(a, insn, Op::Rori) }
    fn roriw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Roriw)
    }
    fn rorw(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Rorw) }
    fn sext_b(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::SextB) }
    fn sext_h(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::SextH) }
    fn zext_h(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::ZextH) }
    fn bclr(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Bclr) }
    fn bclri(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Bclri)
    }
    fn bext(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Bext) }
    fn bexti(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Bexti)
    }
    fn binv(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Binv) }
    fn binvi(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Binvi)
    }
    fn bset(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Bset) }
    fn bseti(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_shift(a, insn, Op::Bseti)
    }
    fn clmul(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Clmul) }
    fn clmulh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Clmulh) }
    fn clmulr(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r(a, insn, Op::Clmulr) }
    fn cbo_inval(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::CboInval)
    }
    fn cbo_clean(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::CboClean)
    }
    fn cbo_flush(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::CboFlush)
    }
    fn cbo_zero(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i(a, insn, Op::CboZero) }
    fn prefetch_i(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::PrefetchI)
    }
    fn prefetch_r(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::PrefetchR)
    }
    fn prefetch_w(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_serialized(a, insn, Op::PrefetchW)
    }
    fn flh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_i_fx(a, insn, Op::Flh) }
    fn fsh(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_s_xf(a, insn, Op::Fsh) }
    fn fmv_x_h(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_xf(a, insn, Op::FmvXH) }
    fn fmv_h_x(a: u64, insn: u32, _c: &mut Self::Context) -> Uop { decode_r_fx(a, insn, Op::FmvHX) }
    fn fcvt_s_h(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtSH)
    }
    fn fcvt_h_s(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtHS)
    }
    fn fcvt_d_h(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtDH)
    }
    fn fcvt_h_d(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        decode_r_fff(a, insn, Op::FcvtHD)
    }
    // ── V (RVV 1.0) ──────────────────────────────────────────────────────
    // The whole instruction word is carried in `imm`; `vector.rs` pulls the
    // vector register numbers, vm, funct6 and the addressing fields out of it
    // at execute time.  Only the *scalar* operands are named here, so that the
    // generic register-read/write plumbing in `step_block` still works: rs1 is
    // the x (or f) source of a .vx/.vf/vset form, and rd is set only for the
    // handful of vector instructions that write a scalar register.
    fn vsetvli(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        decode_vset(insn, Op::Vsetvli)
    }
    fn vsetivli(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        // AVL is the 5-bit uimm in the rs1 field, not a register read.
        Uop {
            op: Op::Vsetivli,
            rd: xd((insn >> 7) & 31),
            imm: insn as i32,
            ..Uop::default()
        }
    }
    fn vsetvl(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            rs2: x((insn >> 20) & 31), // new vtype
            ..decode_vset(insn, Op::Vsetvl)
        }
    }

    fn vload_8(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vload8)
    }
    fn vload_16(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vload16)
    }
    fn vload_32(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vload32)
    }
    fn vload_64(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vload64)
    }
    fn vstore_8(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vstore8)
    }
    fn vstore_16(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vstore16)
    }
    fn vstore_32(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vstore32)
    }
    fn vstore_64(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_vmem(a, insn, c, Op::Vstore64)
    }

    fn vop_ivv(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        decode_vop(insn, Op::VopIvv)
    }
    fn vop_ivi(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        decode_vop(insn, Op::VopIvi)
    }
    fn vop_ivx(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            rs1: x((insn >> 15) & 31),
            ..decode_vop(insn, Op::VopIvx)
        }
    }
    fn vop_mvv(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            // VWXUNARY0 (vmv.x.s, vcpop.m, vfirst.m) writes an integer
            // register.
            rd: if (insn >> 26) & 0x3f == 0b010000 {
                xd((insn >> 7) & 31)
            } else {
                NODESTREG
            },
            ..decode_vop(insn, Op::VopMvv)
        }
    }
    fn vop_mvx(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            rs1: x((insn >> 15) & 31),
            ..decode_vop(insn, Op::VopMvx)
        }
    }
    fn vop_fvv(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            // VWFUNARY0 (vfmv.f.s) writes a floating-point register.
            rd: if (insn >> 26) & 0x3f == 0b010000 {
                f((insn >> 7) & 31)
            } else {
                NODESTREG
            },
            ..decode_vop(insn, Op::VopFvv)
        }
    }
    fn vop_fvf(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.vector {
            return Self::unimp(a, insn, c);
        }
        Uop {
            rs1: f((insn >> 15) & 31),
            ..decode_vop(insn, Op::VopFvf)
        }
    }

    // ---------------- Zcb ----------------
    // Every Zcb encoding is a shorter spelling of an instruction we already
    // execute, so each decodes to that existing Op and gets its execution and
    // its cosim coverage for free.  `insn_size` is derived from the low two
    // bits of the word in `decode()`, not from the Op, so reusing a 32-bit Op
    // for a 16-bit encoding still advances the PC by 2.
    fn c_lbu(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cb_mem(a, insn, c, Op::Lbu, false)
    }
    fn c_lhu(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cb_mem(a, insn, c, Op::Lhu, true)
    }
    fn c_lh(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cb_mem(a, insn, c, Op::Lh, true)
    }
    fn c_sb(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cb_mem(a, insn, c, Op::Sb, false)
    }
    fn c_sh(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cb_mem(a, insn, c, Op::Sh, true)
    }
    fn c_mul(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.rva23 {
            return Self::unimp(a, insn, c);
        }
        decode_ca(a, insn, Op::Mul)
    }
    fn c_zext_b(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        // c.zext.b rd' == andi rd', rd', 255
        decode_cu(a, insn, c, Op::Andi, 255)
    }
    fn c_sext_b(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cu(a, insn, c, Op::SextB, 0)
    }
    fn c_zext_h(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cu(a, insn, c, Op::ZextH, 0)
    }
    fn c_sext_h(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        decode_cu(a, insn, c, Op::SextH, 0)
    }
    fn c_zext_w(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        // c.zext.w rd' == add.uw rd', rd', x0, so rs2 must read as zero.
        decode_cu(a, insn, c, Op::AddUw, 0)
    }
    fn c_not(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        // c.not rd' == xori rd', rd', -1
        decode_cu(a, insn, c, Op::Xori, -1)
    }

    // ---------------- Zcmop / Zimop ----------------
    // c.mop.n is defined to leave all architectural state alone, so it is a
    // plain nop with no destination.
    fn c_mop(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.rva23 {
            return Self::unimp(a, insn, c);
        }
        Uop {
            op: Op::CNop,
            ..Uop::default()
        }
    }
    // mop.r.n / mop.rr.n are "may be operations": absent any extension that
    // gives them meaning they must write 0 to rd and touch nothing else.
    // Op::CNop yields 0, so naming a real rd is all that is needed.  The source
    // registers are deliberately left unread — the spec lets an implementation
    // ignore them, and not naming them keeps the uop free of false
    // dependencies.
    fn mop_r(a: u64, insn: u32, c: &mut Self::Context) -> Uop { decode_mop(a, insn, c) }
    fn mop_rr(a: u64, insn: u32, c: &mut Self::Context) -> Uop { decode_mop(a, insn, c) }

    // ---------------- Zawrs ----------------
    // Both wait-on-reservation-set forms are permitted to terminate the wait
    // immediately and for any reason, so retiring them as nops is compliant.
    fn wrs_nto(a: u64, insn: u32, c: &mut Self::Context) -> Uop { decode_wrs(a, insn, c) }
    fn wrs_sto(a: u64, insn: u32, c: &mut Self::Context) -> Uop { decode_wrs(a, insn, c) }

    // ---------------- Zabha ----------------
    fn amoswap_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoswapB) }
    fn amoadd_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoaddB) }
    fn amoxor_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoxorB) }
    fn amoand_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoandB) }
    fn amoor_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoorB) }
    fn amomin_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmominB) }
    fn amomax_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmomaxB) }
    fn amominu_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmominuB) }
    fn amomaxu_b(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmomaxuB) }
    fn amoswap_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoswapH) }
    fn amoadd_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoaddH) }
    fn amoxor_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoxorH) }
    fn amoand_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoandH) }
    fn amoor_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmoorH) }
    fn amomin_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmominH) }
    fn amomax_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmomaxH) }
    fn amominu_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmominuH) }
    fn amomaxu_h(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_amo(a, i, c, Op::AmomaxuH) }

    // ---------------- Zacas ----------------
    fn amocas_b(a: u64, i: u32, c: &mut Self::Context) -> Uop {
        if !c.zabha {
            return Self::unimp(a, i, c);
        }
        decode_amocas(a, i, c, Op::AmocasB)
    }
    fn amocas_h(a: u64, i: u32, c: &mut Self::Context) -> Uop {
        if !c.zabha {
            return Self::unimp(a, i, c);
        }
        decode_amocas(a, i, c, Op::AmocasH)
    }
    fn amocas_w(a: u64, i: u32, c: &mut Self::Context) -> Uop {
        decode_amocas(a, i, c, Op::AmocasW)
    }
    fn amocas_d(a: u64, i: u32, c: &mut Self::Context) -> Uop {
        decode_amocas(a, i, c, Op::AmocasD)
    }
    fn amocas_q(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.rva23 {
            return Self::unimp(a, insn, c);
        }
        // The quadword form names even/odd register *pairs* for both the
        // comparand (rd) and the swap value (rs2); odd numbers are reserved.
        let rd = (insn >> 7) & 31;
        let rs2 = (insn >> 20) & 31;
        if rd & 1 == 1 || rs2 & 1 == 1 {
            return decode_exceptional(a, insn, Op::Unimp);
        }
        // Execution needs the odd halves of both pairs, which the three uop
        // source slots cannot name, so pass the raw register numbers along in
        // the otherwise-unused immediate and read the high halves directly.
        Uop {
            imm: (rd | (rs2 << 8)) as i32,
            ..decode_amocas(a, insn, c, Op::AmocasQ)
        }
    }

    // ---------------- Zfa ----------------
    fn fli_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_fli(a, i, c, Op::FliS) }
    fn fli_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { decode_fli(a, i, c, Op::FliD) }
    fn fminm_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_fff(a, i, c, Op::FminmS) }
    fn fmaxm_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_fff(a, i, c, Op::FmaxmS) }
    fn fminm_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_fff(a, i, c, Op::FminmD) }
    fn fmaxm_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_fff(a, i, c, Op::FmaxmD) }
    fn fround_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_ff(a, i, c, Op::FroundS) }
    fn froundnx_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_ff(a, i, c, Op::FroundnxS) }
    fn fround_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_ff(a, i, c, Op::FroundD) }
    fn froundnx_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_ff(a, i, c, Op::FroundnxD) }
    fn fcvtmod_w_d(a: u64, insn: u32, c: &mut Self::Context) -> Uop {
        if !c.rva23 {
            return Self::unimp(a, insn, c);
        }
        decode_r_xf(a, insn, Op::FcvtmodWD)
    }
    fn fleq_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_xff(a, i, c, Op::FleqS) }
    fn fltq_s(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_xff(a, i, c, Op::FltqS) }
    fn fleq_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_xff(a, i, c, Op::FleqD) }
    fn fltq_d(a: u64, i: u32, c: &mut Self::Context) -> Uop { gate_xff(a, i, c, Op::FltqD) }

    fn unimp(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        log::warn!("Unknown instruction: {a:016x} {insn:08x} -> unimp");
        decode_exceptional(a, insn, Op::Unimp)
    }
    fn end(a: u64, insn: u32, _c: &mut Self::Context) -> Uop {
        log::warn!("Unknown instruction: {a:016x} {insn:08x} -> end");
        decode_exceptional(a, insn, Op::End)
    }
}

/// Generate a source integer `Reg`
/// # Panics
/// Trying to name a register > 31
#[must_use]
pub fn x(r: u32) -> Reg {
    debug_assert!(r < 32);
    Reg::new(r)
}

/// Generate a destination integer `Reg`
/// # Panics
/// Trying to name a register > 31
#[must_use]
pub fn xd(r: u32) -> Reg {
    debug_assert!(r < 32);
    // Remap x0 to the dummy location 64.  This turns the write into
    // branch-free code, but the real payoff will come later when we
    // amortize this
    Reg::new(((r + 63) & 63) + 1)
}

/// Generate a source or destination floating point `Reg`
/// # Panics
/// Trying to name a register > 31
#[must_use]
pub fn f(r: u32) -> Reg {
    debug_assert!(r < 32);
    Reg::new(r + 32)
}

fn decode_u(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31), // [11:7]
        imm: (word & 0xfffff000) as i32,
        ..Uop::default()
    }
}

fn decode_auipc(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31), // [11:7]
        imm: (word & 0xfffff000) as i32,
        ..Uop::default()
    }
}

fn decode_serialized(_addr: u64, _word: u32, op: Op) -> Uop {
    Uop {
        op,
        ..Uop::default()
    }
}

fn decode_exceptional(_addr: u64, _word: u32, op: Op) -> Uop {
    Uop {
        op,
        ..Uop::default()
    }
}

fn decode_j(_addr: u64, word: u32, op: Op) -> Uop {
    let iword = word as i32;
    Uop {
        op,
        rd: xd((word >> 7) & 31), // [11:7]
        imm: (iword >> 31 << 20 | // imm[31:20] = [31]
             (iword & 0x000f_f000) | // imm[19:12] = [19:12]
             ((iword & 0x0010_0000) >> 9) | // imm[11] = [20]
             ((iword & 0x7fe0_0000) >> 20)), // imm[10:1] = [30:21]
        ..Uop::default()
    }
}

fn decode_empty(_addr: u64, _word: u32, op: Op) -> Uop {
    Uop {
        op,
        ..Uop::default()
    }
}

fn decode_b(_addr: u64, word: u32, op: Op) -> Uop {
    let iword = word as i32;
    Uop {
        op,
        rs1: x((word >> 15) & 31), // [19:15]
        rs2: x((word >> 20) & 31), // [24:20]
        imm: (iword >> 31 << 12 | // imm[31:12] = [31]
            ((iword << 4) & 0x0000_0800) | // imm[11] = [7]
            ((iword >> 20) & 0x0000_07e0) | // imm[10:5] = [30:25]
            ((iword >> 7) & 0x0000_001e)), // imm[4:1] = [11:8]
        ..Uop::default()
    }
}

fn decode_csr(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),           // [11:7]
        rs1: x((word >> 15) & 31),          // [19:15], also uimm
        imm: ((word >> 20) & 0xfff) as i32, // [31:20]
        ..Uop::default()
    }
}

fn decode_csri(_addr: u64, word: u32, op: Op) -> Uop {
    // uimm is not a register read
    Uop {
        op,
        rd: xd((word >> 7) & 31),           // [11:7]
        rs1: x((word >> 15) & 31),          // [19:15], also uimm
        imm: ((word >> 20) & 0xfff) as i32, // [31:20]
        ..Uop::default()
    }
}

fn decode_i(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),  // [11:7]
        rs1: x((word >> 15) & 31), // [19:15]
        imm: (word as i32) >> 20,  // [31:20]
        ..Uop::default()
    }
}

fn decode_i_fx(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: f((word >> 7) & 31),   // [11:7]
        rs1: x((word >> 15) & 31), // [19:15]
        imm: (word as i32) >> 20,  // [31:20]
        ..Uop::default()
    }
}

fn decode_r(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),  // [11:7]
        rs1: x((word >> 15) & 31), // [19:15]
        rs2: x((word >> 20) & 31), // [24:20]
        ..Uop::default()
    }
}

fn decode_r_xf(_addr: u64, word: u32, op: Op) -> Uop {
    #[allow(clippy::cast_possible_truncation)]
    Uop {
        op,
        rd: xd((word >> 7) & 31),  // [11:7]
        rs1: f((word >> 15) & 31), // [19:15]
        rm: ((word >> 12) & 7) as u8,
        ..Uop::default()
    }
}

fn decode_r_xff(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),  // [11:7]
        rs1: f((word >> 15) & 31), // [19:15]
        rs2: f((word >> 20) & 31), // [24:20]
        ..Uop::default()
    }
}

fn decode_r_fx(_addr: u64, word: u32, op: Op) -> Uop {
    #[allow(clippy::cast_possible_truncation)]
    Uop {
        op,
        rd: f((word >> 7) & 31),   // [11:7]
        rs1: x((word >> 15) & 31), // [19:15]
        rm: ((word >> 12) & 7) as u8,
        ..Uop::default()
    }
}

fn decode_r_fff(_addr: u64, word: u32, op: Op) -> Uop {
    #[allow(clippy::cast_possible_truncation)]
    Uop {
        op,
        rd: f((word >> 7) & 31),
        rs1: f((word >> 15) & 31),
        rs2: f((word >> 20) & 31),
        rm: ((word >> 12) & 7) as u8,
        ..Uop::default()
    }
}

fn decode_r_shift(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),
        rs1: x((word >> 15) & 31),
        imm: ((word >> 20) & 0x3f) as i32,
        ..Uop::default()
    }
}

fn decode_r2_ffff(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: f((word >> 7) & 31),
        rs1: f((word >> 15) & 31),
        rs2: f((word >> 20) & 31),
        rs3: f((word >> 27) & 31),
        rm: ((word >> 12) & 7) as u8,
        ..Uop::default()
    }
}

/// A vector arithmetic instruction: no scalar operands by default, and the
/// entire word kept in `imm` for `vector.rs` to decode.
fn decode_vop(word: u32, op: Op) -> Uop {
    Uop {
        op,
        imm: word as i32,
        ..Uop::default()
    }
}

/// vsetvli / vsetvl: reads x[rs1] as AVL and writes x[rd].
fn decode_vset(word: u32, op: Op) -> Uop {
    Uop {
        op,
        rd: xd((word >> 7) & 31),
        rs1: x((word >> 15) & 31),
        imm: word as i32,
        ..Uop::default()
    }
}

/// A vector load or store.  rs1 is the base address; the rs2 field is a second
/// scalar only for the strided forms (mop=0b10) — for the indexed forms it
/// names a vector index register instead, so we must not claim to read it.
fn decode_vmem(a: u64, word: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.vector {
        return Decoder::unimp(a, word, c);
    }
    let strided = (word >> 26) & 3 == 0b10;
    Uop {
        op,
        rs1: x((word >> 15) & 31),
        rs2: if strided {
            x((word >> 20) & 31)
        } else {
            ZEROREG
        },
        imm: word as i32,
        ..Uop::default()
    }
}

/// Zcb byte/halfword load or store.  Both use the CL/CS register fields —
/// base in insn[9:7], data in insn[4:2], both offset by 8 — and differ only in
/// the immediate: the byte forms take a 2-bit offset from insn[5] (high) and
/// insn[6] (low), while the halfword forms take a single bit from insn[5]
/// scaled by 2.  `halfword` selects between the two.
///
/// A load names rd and a store names rs2; `Op::Sb`/`Op::Sh` are the only stores
/// here, so keying off the op keeps one helper for both directions.
fn decode_cb_mem(a: u64, insn: u32, c: &mut Decoder, op: Op, halfword: bool) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    let base = ((insn >> 7) & 7) + 8;
    let data = ((insn >> 2) & 7) + 8;
    let imm = if halfword {
        ((insn >> 5) & 1) << 1
    } else {
        (((insn >> 5) & 1) << 1) | ((insn >> 6) & 1)
    } as i32;

    if matches!(op, Op::Sb | Op::Sh) {
        Uop {
            op,
            rs1: x(base),
            rs2: x(data),
            imm,
            ..Uop::default()
        }
    } else {
        Uop {
            op,
            rd: xd(data),
            rs1: x(base),
            imm,
            ..Uop::default()
        }
    }
}

/// Zcb single-register ALU form (c.zext.b, c.not, ...): rd and rs1 are the same
/// 3-bit register field at insn[9:7], and the operation is expressed as an
/// existing op plus a fixed immediate.
fn decode_cu(a: u64, insn: u32, c: &mut Decoder, op: Op, imm: i32) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    let r = ((insn >> 7) & 7) + 8;
    Uop {
        op,
        rd: xd(r),
        rs1: x(r),
        rs2: ZEROREG,
        imm,
        ..Uop::default()
    }
}

/// Zimop: write 0 to rd, leave everything else alone.
fn decode_mop(a: u64, insn: u32, c: &mut Decoder) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    Uop {
        op: Op::CNop,
        rd: xd((insn >> 7) & 31),
        ..Uop::default()
    }
}

/// A Zabha byte/halfword AMO: same shape as the existing word/doubleword AMOs.
fn decode_amo(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.zabha {
        return Decoder::unimp(a, insn, c);
    }
    decode_r(a, insn, op)
}

/// A Zacas compare-and-swap.  Unlike every other AMO, rd is *also* a source —
/// it supplies the comparand — so it is named again through the third source
/// slot.
fn decode_amocas(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.zacas {
        return Decoder::unimp(a, insn, c);
    }
    Uop {
        rs3: x((insn >> 7) & 31),
        ..decode_r(a, insn, op)
    }
}

/// Zfa fli: the "source" is a 5-bit index into a table of 32 constants held in
/// the rs1 field, so nothing is read from the register file.
fn decode_fli(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    Uop {
        op,
        rd: f((insn >> 7) & 31),
        imm: ((insn >> 15) & 31) as i32,
        ..Uop::default()
    }
}

/// rva23-gated wrappers over the existing FP operand-shape decoders.
fn gate_fff(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    decode_r_fff(a, insn, op)
}

fn gate_xff(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    decode_r_xff(a, insn, op)
}

/// One FP source and one FP destination (fround/froundnx).  The rs2 field holds
/// the opcode selector rather than a register, so — unlike `decode_r_fff` — it
/// must not be named as a source.
fn gate_ff(a: u64, insn: u32, c: &mut Decoder, op: Op) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    #[allow(clippy::cast_possible_truncation)]
    Uop {
        op,
        rd: f((insn >> 7) & 31),
        rs1: f((insn >> 15) & 31),
        rm: ((insn >> 12) & 7) as u8,
        ..Uop::default()
    }
}

/// Zawrs: retire immediately, writing nothing.
fn decode_wrs(a: u64, insn: u32, c: &mut Decoder) -> Uop {
    if !c.rva23 {
        return Decoder::unimp(a, insn, c);
    }
    Uop {
        op: Op::CNop,
        ..Uop::default()
    }
}

fn decode_s(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rs1: x((word >> 15) & 31),
        rs2: x((word >> 20) & 31),
        imm: sign_extend((word >> 20) & 0xfe0 | (word >> 7) & 31, 12),
        ..Uop::default()
    }
}

fn decode_s_xf(_addr: u64, word: u32, op: Op) -> Uop {
    Uop {
        op,
        rs1: x((word >> 15) & 31),
        rs2: f((word >> 20) & 31),
        imm: sign_extend((word >> 20) & 0xfe0 | (word >> 7) & 31, 12),
        ..Uop::default()
    }
}
