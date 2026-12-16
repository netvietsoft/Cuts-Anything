//! AArch64 calls that do not return, shown by the callee's own code: a
//! routine that leaves through an exception-return epilogue, a jump into the
//! import stub of a function that does not return, and a callee larger than
//! the old proof bounds.
//!
//! The fixtures are hand-assembled A64. Every expected address is derived
//! from the encodings written here.

mod common;

use anyhow::Result;
use common::{Scratch, corpus};
use cuts::{
    analysis::{self, FunctionGraph, Limits, NORETURN_WARNING_PREFIX},
    image::Image,
};

const TEXT: u64 = corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64;
const LIMITS: Limits = Limits {
    max_instructions: 1024,
    max_blocks: 256,
};
const RET: u32 = 0xd65f_03c0;
const NOP: u32 = 0xd503_201f;
/// `BRK #1`, the trap compilers leave after a call they know does not return.
const BRK: u32 = 0xd420_0020;

/// `BL` from `from` to `to`.
fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

/// `B` from `from` to `to`.
fn b(from: u64, to: u64) -> u32 {
    0x1400_0000 | (((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff)
}

fn code_of(words: &[(u64, u32)], len: usize) -> Vec<u8> {
    let mut code = vec![0_u8; len];
    for &(offset, word) in words {
        code[offset as usize..offset as usize + 4].copy_from_slice(&word.to_le_bytes());
    }
    code
}

fn symbol_image(scratch: &Scratch, code: &[u8], symbols: &[(&str, u64, u64)]) -> Result<Image> {
    let symbols: Vec<_> = symbols
        .iter()
        .map(|&(name, offset, size)| (name.to_owned(), offset, size))
        .collect();
    let layout = corpus::elf64(183, code, &symbols, Vec::new(), false);
    Image::open(&scratch.file("fixture.elf", &layout.bytes))
}

fn addresses(graph: &FunctionGraph, base: u64) -> Vec<u64> {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|record| record.address - base)
        .collect()
}

fn evidence(graph: &FunctionGraph) -> Vec<&str> {
    graph
        .warnings
        .iter()
        .filter_map(|warning| warning.strip_prefix(NORETURN_WARNING_PREFIX))
        .collect()
}

#[test]
fn an_exception_return_epilogue_ends_a_call_that_a_declared_start_follows() -> Result<()> {
    // `resume` ends as GCC's `__builtin_eh_return` does: it loads a
    // register, reloads its frame record and adds the register to the
    // stack pointer before RET. `shared` reaches the same epilogue from a
    // path that sets the register to zero, as `_Unwind_RaiseException`
    // does when it returns an error code.
    let words = [
        // caller, then the declared start of `next`.
        (0x00, bl(0x00, 0x20)),
        (0x04, RET),
        // A caller with code after its call.
        (0x08, bl(0x08, 0x20)),
        (0x0c, RET),
        // A caller of `shared`; BRK #1 follows its call.
        (0x10, bl(0x10, 0x60)),
        (0x14, BRK),
        // resume
        (0x20, 0xa9bf_7bfd), // stp x29, x30, [sp, #-0x10]!
        (0x24, bl(0x24, 0x50)),
        (0x28, 0xf940_67a4), // ldr x4, [x29, #0xc8]
        (0x2c, 0xa8c1_7bfd), // ldp x29, x30, [sp], #0x10
        (0x30, 0x8b24_63ff), // add sp, sp, x4
        (0x34, RET),
        // helper
        (0x50, RET),
        // shared
        (0x60, 0xa9bf_7bfd), // stp x29, x30, [sp, #-0x10]!
        (0x64, bl(0x64, 0x50)),
        (0x68, 0xb400_0060), // cbz x0, 0x74
        (0x6c, 0xf940_67a4), // ldr x4, [x29, #0xc8]
        (0x70, b(0x70, 0x78)),
        (0x74, 0xd280_0004), // mov x4, #0
        (0x78, 0xa8c1_7bfd), // ldp x29, x30, [sp], #0x10
        (0x7c, 0x8b24_63ff), // add sp, sp, x4
        (0x80, RET),
    ];
    let scratch = Scratch::new("a64-eh-return");
    let image = symbol_image(
        &scratch,
        &code_of(&words, 0x90),
        &[("caller", 0x00, 4), ("next", 0x04, 4)],
    )?;

    // The call ends `caller`: `resume` returns only through the epilogue
    // that moves the stack pointer by a loaded register, and `next` starts
    // right after the call.
    let caller = analysis::analyze_function(&image, TEXT, LIMITS)?;
    assert_eq!(addresses(&caller, TEXT), [0x00]);
    assert_eq!(caller.noreturn_calls(), [TEXT]);
    let found = evidence(&caller);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("each return first adds a register it loads to the stack pointer"),
        "{found:?}"
    );
    assert!(
        found[0].contains(&format!("a declared function starts at 0x{:x}", TEXT + 4)),
        "{found:?}"
    );

    // Such a routine resumes somewhere it computes. Where code follows the
    // call and no table says another function starts there, the
    // fallthrough stays.
    let live = analysis::analyze_function(&image, TEXT + 0x08, LIMITS)?;
    assert_eq!(addresses(&live, TEXT), [0x08, 0x0c]);
    assert!(live.noreturn_calls().is_empty());

    // `shared` returns to its caller on the path that sets the register to
    // zero: its epilogue is not evidence, even with a trap after the call.
    let shared = analysis::analyze_function(&image, TEXT + 0x10, LIMITS)?;
    assert_eq!(addresses(&shared, TEXT), [0x10, 0x14]);
    assert!(shared.noreturn_calls().is_empty());
    Ok(())
}

/// A sectionless AArch64 ELF64 image of one LOAD mapped at zero: code at
/// 0x200, a dynamic table at 0x400, its symbol table at 0x480, its string
/// table at 0x500 and one JUMP_SLOT relocation per import at 0x580, binding
/// the slots at 0x600, 0x608 and so on.
fn imports_image(scratch: &Scratch, words: &[(u64, u32)], imports: &[&str]) -> Result<Image> {
    let mut bytes = vec![0_u8; 0x700];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    corpus::le16(&mut bytes, 16, 3); // ET_DYN
    corpus::le16(&mut bytes, 18, 183);
    corpus::le32(&mut bytes, 20, 1);
    corpus::le64(&mut bytes, 24, 0x200);
    corpus::le64(&mut bytes, 32, 64);
    corpus::le16(&mut bytes, 52, 64);
    corpus::le16(&mut bytes, 54, 56);
    corpus::le16(&mut bytes, 56, 2);
    let mut strings = vec![0_u8];
    let names: Vec<u32> = imports
        .iter()
        .map(|name| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            offset
        })
        .collect();
    // (type, flags, offset, size)
    for (index, (kind, flags, offset, size)) in
        [(1_u32, 5_u32, 0_u64, 0x700_u64), (2, 4, 0x400, 8 * 16)]
            .into_iter()
            .enumerate()
    {
        let at = 64 + index * 56;
        corpus::le32(&mut bytes, at, kind);
        corpus::le32(&mut bytes, at + 4, flags);
        for (field, value) in [offset, offset, offset, size, size, 0x1000]
            .into_iter()
            .enumerate()
        {
            corpus::le64(&mut bytes, at + 8 + field * 8, value);
        }
    }
    let dynamic = [
        (6_u64, 0x480_u64),             // DT_SYMTAB
        (5, 0x500),                     // DT_STRTAB
        (10, strings.len() as u64),     // DT_STRSZ
        (11, 24),                       // DT_SYMENT
        (23, 0x580),                    // DT_JMPREL
        (2, 24 * imports.len() as u64), // DT_PLTRELSZ
        (20, 7),                        // DT_PLTREL: RELA
        (0, 0),
    ];
    for (index, (tag, value)) in dynamic.into_iter().enumerate() {
        corpus::le64(&mut bytes, 0x400 + index * 16, tag);
        corpus::le64(&mut bytes, 0x408 + index * 16, value);
    }
    for (index, &name) in names.iter().enumerate() {
        let symbol = 0x480 + (index + 1) * 24;
        corpus::le32(&mut bytes, symbol, name);
        bytes[symbol + 4] = 0x12; // STB_GLOBAL, STT_FUNC
        let relocation = 0x580 + index * 24;
        corpus::le64(&mut bytes, relocation, 0x600 + index as u64 * 8);
        // R_AARCH64_JUMP_SLOT
        corpus::le64(
            &mut bytes,
            relocation + 8,
            ((index as u64 + 1) << 32) | 1026,
        );
    }
    bytes[0x500..0x500 + strings.len()].copy_from_slice(&strings);
    for &(address, word) in words {
        corpus::le32(&mut bytes, address as usize, word);
    }
    Image::open(&scratch.file("imports.so", &bytes))
}

/// The import stub of the slot at `slot`, placed at `at`: `ADRP x16`,
/// `LDR x17, [x16, #slot]`, `ADD x16, x16, #slot`, `BR x17`. Every address
/// of the fixture is in page zero.
fn stub(at: u64, slot: u32) -> [(u64, u32); 4] {
    [
        (at, 0x9000_0010),
        (at + 4, 0xf940_0211 | ((slot / 8) << 10)),
        (at + 8, 0x9100_0210 | (slot << 10)),
        (at + 12, 0xd61f_0220),
    ]
}

#[test]
fn a_jump_into_the_stub_of_a_noreturn_import_ends_the_path_like_a_call_of_it() -> Result<()> {
    let mut words = vec![
        // f: calls the thunk the outliner left, `MOV w0, #1; B exit@plt`.
        (0x200, bl(0x200, 0x210)),
        (0x204, RET),
        (0x210, 0x5280_0020), // mov w0, #1
        (0x214, b(0x214, 0x240)),
        // g: calls a thunk that jumps to the stub of `puts`.
        (0x220, bl(0x220, 0x230)),
        (0x224, RET),
        (0x230, 0x5280_0020),
        (0x234, b(0x234, 0x250)),
        // h: calls a thunk that makes a call and then jumps to `exit`; a
        // trap follows the call.
        (0x260, bl(0x260, 0x270)),
        (0x264, BRK),
        (0x270, 0xa9bf_7bfd), // stp x29, x30, [sp, #-0x10]!
        (0x274, bl(0x274, 0x290)),
        (0x278, 0xa8c1_7bfd), // ldp x29, x30, [sp], #0x10
        (0x27c, b(0x27c, 0x240)),
        (0x290, RET),
    ];
    words.extend(stub(0x240, 0x600));
    words.extend(stub(0x250, 0x608));
    let scratch = Scratch::new("a64-stub-tail");
    let image = imports_image(&scratch, &words, &["exit", "puts"])?;

    // The thunk makes no call and its only path ends in the stub of
    // `exit`: nothing runs after the call to it.
    let f = analysis::analyze_function(&image, 0x200, LIMITS)?;
    assert_eq!(addresses(&f, 0), [0x200]);
    assert_eq!(f.noreturn_calls(), [0x200]);
    let found = evidence(&f);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("none of the 6 instructions reachable from it returns"),
        "{found:?}"
    );

    // `puts` returns to the caller of the thunk.
    let g = analysis::analyze_function(&image, 0x220, LIMITS)?;
    assert_eq!(addresses(&g, 0), [0x220, 0x224]);
    assert!(g.noreturn_calls().is_empty());

    // A thunk that makes a returning call first still ends in `exit`: no
    // path of it returns.
    let h = analysis::analyze_function(&image, 0x260, LIMITS)?;
    assert_eq!(addresses(&h, 0), [0x260]);
    assert_eq!(h.noreturn_calls(), [0x260]);
    let found = evidence(&h);
    assert!(
        found[0].contains("of the 8 instructions reachable from it"),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn a_callee_of_three_hundred_instructions_is_examined_to_its_end() -> Result<()> {
    // `big` is 300 NOPs and BRK #1: more than the 256 instructions the
    // traversal used to stop at.
    let mut words = vec![(0x00, bl(0x00, 0x10)), (0x04, RET)];
    words.extend((0..300).map(|index| (0x10 + index * 4, NOP)));
    words.push((0x10 + 300 * 4, BRK));
    let scratch = Scratch::new("a64-big-callee");
    let image = symbol_image(
        &scratch,
        &code_of(&words, 0x10 + 301 * 4),
        &[("caller", 0x00, 4), ("next", 0x04, 4)],
    )?;
    let caller = analysis::analyze_function(&image, TEXT, LIMITS)?;
    assert_eq!(addresses(&caller, TEXT), [0x00]);
    assert_eq!(caller.noreturn_calls(), [TEXT]);
    let found = evidence(&caller);
    assert!(
        found[0].contains("none of the 301 instructions reachable from it returns"),
        "{found:?}"
    );
    Ok(())
}
