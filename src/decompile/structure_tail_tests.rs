//! Indirect jumps that leave the function as tail calls.

use crate::decompile::emit::tests::{check_citations, check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    absolute, add, block, call, constant, function, read, write,
};
use crate::ir::{CallConvention, ControlTarget, Effect, FunctionIr, Location, Value};

/// `jmp [address]`, a jump through a fixed slot.
fn jump_through(address: u64) -> Effect {
    Effect::Branch {
        target: ControlTarget::Indirect {
            value: Value::Read {
                location: Box::new(Location::Memory {
                    address: absolute(address),
                    bits: 64,
                }),
            },
        },
        condition: None,
    }
}

/// `jmp rax`.
fn jump_to(root: &str) -> Effect {
    Effect::Branch {
        target: ControlTarget::Indirect { value: read(root) },
        condition: None,
    }
}

/// `rdi = rsi; jmp [0x9000]`: a stub that forwards to a slot's function.
fn slot_stub() -> FunctionIr {
    function(vec![block(
        0,
        &[],
        vec![write("rdi", read("rsi")), jump_through(0x9000)],
    )])
}

#[test]
fn a_jump_through_a_fixed_slot_with_the_entry_stack_is_a_tail_call() {
    let ir = slot_stub();
    let output = run(&ir, Some(side("elf", "x86_64")));
    let text = text(&output);
    assert!(text.contains("/* tail call */"), "{text}");
    // Bracketed whole: `return ((*p)(args));`.
    assert!(text.contains("return ((*"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    // The jump's own state reaches the callee: rdi holds rsi.
    assert!(text.contains("(rsi"), "{text}");
    assert_eq!(check_traces("slot_stub", &ir, &output), 6);
    check_citations("slot_stub", &output);
}

#[test]
fn a_jump_to_what_a_call_returned_stays_an_indirect_jump() {
    // A delay-load thunk: the resolver's result is the function to run.
    let ir = function(vec![block(
        0,
        &[],
        vec![call(CallConvention::MicrosoftX64, Some(1)), jump_to("rax")],
    )]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    let text = text(&output);
    assert!(text.contains("__jump_indirect"), "{text}");
    assert!(!text.contains("tail call"), "{text}");
}
#[test]
fn a_jump_with_a_frame_of_its_own_stays_an_indirect_jump() {
    // rsp is 8 below its entry value at the jump: not a tail call.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rsp", add(read("rsp"), constant(u64::MAX - 7))),
            jump_through(0x9000),
        ],
    )]);
    let output = run(&ir, Some(side("elf", "x86_64")));
    let text = text(&output);
    assert!(text.contains("__jump_indirect"), "{text}");
    assert!(!text.contains("tail call"), "{text}");
}

#[test]
fn a_jump_through_a_table_entry_stays_an_indirect_jump() {
    // `jmp [0x5000 + rcx * 8]`: maybe a switch whose table is unknown.
    let ir = function(vec![block(
        0,
        &[],
        vec![Effect::Branch {
            target: ControlTarget::Indirect {
                value: Value::Read {
                    location: Box::new(Location::Memory {
                        address: crate::ir::EffectiveAddress::from(
                            crate::ir::EffectiveAddressParts {
                                index: Some(crate::decompile::ssa_build::tests::slice(
                                    "rcx", 0, 64,
                                )),
                                scale: 8,
                                displacement: 0x5000,
                                absolute: None,
                                ..absolute(0).into_parts()
                            },
                        ),
                        bits: 64,
                    }),
                },
            },
            condition: None,
        }],
    )]);
    let output = run(&ir, Some(side("elf", "x86_64")));
    let text = text(&output);
    assert!(text.contains("__jump_indirect"), "{text}");
}

#[test]
fn an_aarch64_jump_with_the_link_register_set_to_a_constant_stays_an_indirect_jump() {
    // `ldr x0, [x1]; adr x30, 0x40; br x16`: the target returns to 0x40, inside this
    // function, not to the caller (Arm ARM: RET branches to X30). That is
    // a call, not a tail call.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write(
                "x0",
                Value::Read {
                    location: Box::new(Location::Memory {
                        address: crate::decompile::ssa_build::tests::based("x1", 0),
                        bits: 64,
                    }),
                },
            ),
            write("x30", constant(0x40)),
            jump_to("x16"),
        ],
    )]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let text = text(&output);
    assert!(text.contains("__jump_indirect"), "{text}");
    assert!(!text.contains("tail call"), "{text}");
}

#[test]
fn an_aarch64_jump_with_the_entry_link_register_is_a_tail_call() {
    // `x0 = [x1]; br x16` leaves X30 and SP as they came: the target
    // returns straight to the caller.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write(
                "x0",
                Value::Read {
                    location: Box::new(Location::Memory {
                        address: crate::decompile::ssa_build::tests::based("x1", 0),
                        bits: 64,
                    }),
                },
            ),
            jump_to("x16"),
        ],
    )]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let text = text(&output);
    assert!(text.contains("/* tail call */"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    assert_eq!(check_traces("aarch64 tail jump", &ir, &output), 6);
}

#[test]
fn an_aarch64_register_jump_without_memory_writes_is_a_tail_call_under_current_profile() {
    // `x16 = x0; br x16`: touches no memory, leaves X30 and SP unchanged.
    let ir = function(vec![block(
        0,
        &[],
        vec![write("x16", read("x0")), jump_to("x16")],
    )]);
    let output = crate::decompile::emit::tests::run_profile(
        &ir,
        Some(side("elf", "aarch64")),
        crate::decompile::profile::current(),
    );
    let text = text(&output);
    assert!(text.contains("/* tail call */"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    assert!(check_traces("aarch64 reg tail jump", &ir, &output) > 0);
}

#[test]
fn a_jump_through_a_pointer_argument_is_a_tail_call() {
    // `rdi = [rdi]; jmp rsi` with the entry stack: a call of the function
    // rsi points to.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write(
                "rdi",
                Value::Read {
                    location: Box::new(Location::Memory {
                        address: crate::decompile::ssa_build::tests::based("rdi", 0),
                        bits: 64,
                    }),
                },
            ),
            jump_to("rsi"),
        ],
    )]);
    let output = run(&ir, Some(side("elf", "x86_64")));
    let text = text(&output);
    assert!(text.contains("/* tail call */"), "{text}");
    assert_eq!(check_traces("pointer_argument", &ir, &output), 6);
}

/// `autia x16, x17`: authenticate X16 into itself.
fn authenticate_x16() -> Effect {
    use crate::decompile::ssa_build::tests::slice;
    Effect::Aarch64PointerAuth {
        op: crate::ir::Aarch64PacOp::Authenticate,
        key: crate::ir::Aarch64PacKey::Ia,
        pointer: read("x16"),
        modifier: Some(Box::new(read("x17"))),
        modifier2: None,
        destination: Some(slice("x16", 0, 64)),
    }
}

/// `ldr x16, [0x9000]`, then `autia x16, x17` `count` times, then `br x16`.
fn authenticated_jump(count: usize) -> FunctionIr {
    let mut effects = vec![write(
        "x16",
        Value::Read {
            location: Box::new(Location::Memory {
                address: absolute(0x9000),
                bits: 64,
            }),
        },
    )];
    effects.extend((0..count).map(|_| authenticate_x16()));
    effects.push(jump_to("x16"));
    function(vec![block(0, &[], effects)])
}

#[test]
fn a_chain_of_authentications_before_a_jump_is_followed_to_a_bounded_depth() {
    // Finding 2-P1: the judgement of the jump's target followed one
    // authentication per stack frame.
    const PROBE: &str = "structure_tail::tail_target";
    for count in [1_usize, 16, 17, 200, 5_000] {
        let ir = authenticated_jump(count);
        crate::recursion_probe::reset(PROBE);
        let output = run(&ir, Some(side("macho", "aarch64")));
        let depth = crate::recursion_probe::max(PROBE);
        let text = text(&output);
        assert_eq!(depth, 1, "{count} authentications: {depth} frames");
        if count <= 16 {
            assert!(text.contains("/* tail call */"), "{count}: {text}");
        } else {
            // Past the limit the jump is not judged: it stays an explicit
            // indirect jump.
            assert!(!text.contains("tail call"), "{count}");
            assert!(text.contains("__jump_indirect"), "{count}");
        }
    }
}

/// A Microsoft x64 resolver thunk: the argument registers spilled to the
/// home space, `rsp -= 0x28`, a call, the registers reloaded, `rsp +=
/// 0x28` and `jmp rax`. `between` stands after the call.
fn resolver_thunk(argument: Value, between: Vec<Effect>) -> FunctionIr {
    use crate::decompile::ssa_build::tests::{based, load, store};
    let arguments = ["rcx", "rdx", "r8", "r9"];
    let mut effects: Vec<Effect> = arguments
        .iter()
        .enumerate()
        .map(|(index, root)| store(based("rsp", 8 + 8 * index as i64), read(root)))
        .collect();
    effects.push(write("rsp", add(read("rsp"), constant(u64::MAX - 0x27))));
    effects.push(write("rcx", argument));
    effects.push(call(CallConvention::MicrosoftX64, Some(1)));
    effects.extend(between);
    effects.extend(
        arguments
            .iter()
            .enumerate()
            .map(|(index, root)| write(root, load(based("rsp", 0x30 + 8 * index as i64)))),
    );
    effects.push(write("rsp", add(read("rsp"), constant(0x28))));
    effects.push(jump_to("rax"));
    function(vec![block(0, &[], effects)])
}

#[test]
fn a_resolver_thunk_that_reloads_its_spilled_arguments_tail_calls_the_result() {
    let ir = resolver_thunk(constant(0x5000), Vec::new());
    let output = crate::decompile::emit::tests::run_profile(
        &ir,
        Some(side("pe", "x86_64")),
        crate::decompile::profile::current(),
    );
    let text = text(&output);
    // The entry values pass on untouched: the callee takes what the
    // caller passed, as `(?)` says.
    assert!(text.contains("(*v1)(?)); /* tail call */"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    // The spills nothing printed reads are saves the header names.
    assert!(!text.contains("rsp + 8"), "{text}");
    assert!(
        text.contains("saves of rcx, rdx, r8, r9 not shown"),
        "{text}"
    );
    assert!(check_traces("resolver_thunk", &ir, &output) > 0);
    // Before the use-types layer the jump stays as it is.
    let before = crate::decompile::emit::tests::run_profile(
        &ir,
        Some(side("pe", "x86_64")),
        crate::decompile::profile::without_use_types(crate::decompile::profile::current()),
    );
    let before = crate::decompile::emit::tests::text(&before);
    assert!(before.contains("__jump_indirect"), "{before}");
}

#[test]
fn vtable_tail_call_through_phi_object_or_constant_slot_becomes_a_tail_call() {
    use crate::decompile::ssa_build::tests::{based, branch, load, slice};
    use crate::ir::{Aarch64Condition, EffectiveAddress, EffectiveAddressParts};

    let jump = |target: u64| branch(target, None);
    let cond_nz = |root: &str, target: u64| Effect::Aarch64Branch {
        target,
        condition: Aarch64Condition::Zero {
            value: read(root),
            negate: true,
        },
    };
    let jump_indirect = |root: &str| Effect::Branch {
        target: ControlTarget::Indirect { value: read(root) },
        condition: None,
    };

    // Case 1: if (x1 != 0) x0 = *x0; else x0 = foo(); return (*(x0->vtable + 0x40))(x0);
    let ir_phi = function(vec![
        block(0, &[1, 2], vec![cond_nz("x1", 1), jump(2)]),
        block(1, &[3], vec![write("x0", load(based("x0", 0))), jump(3)]),
        block(
            2,
            &[3],
            vec![call(CallConvention::Aapcs64, Some(0)), jump(3)],
        ),
        block(
            3,
            &[],
            vec![
                write("x8", load(based("x0", 0))),
                write("x5", load(based("x8", 0x40))),
                jump_indirect("x5"),
            ],
        ),
    ]);
    let out_phi = run(&ir_phi, Some(side("elf", "aarch64")));
    let txt_phi = text(&out_phi);
    assert!(txt_phi.contains("/* tail call */"), "{txt_phi}");
    assert!(!txt_phi.contains("__jump_indirect"), "{txt_phi}");

    // Case 2: constant vtable slot index: w8 = 5; x9 = *x0; x1 = *(x9 + ((uint64_t)w8 << 3)); br x1
    let scaled_addr = EffectiveAddress::from(EffectiveAddressParts {
        base: Some(slice("x9", 0, 64)),
        index: Some(slice("x8", 0, 32)),
        scale: 8,
        displacement: 0,
        absolute: None,
        ..absolute(0).into_parts()
    });
    let ir_const_idx = function(vec![block(
        0,
        &[],
        vec![
            Effect::Write {
                destination: crate::decompile::ssa_build::tests::location("x8", 0, 32),
                value: crate::ir::Value::Constant { value: 5, bits: 32 },
                zero_extend_upper: true,
            },
            write("x9", load(based("x0", 0))),
            write("x1", load(scaled_addr)),
            jump_indirect("x1"),
        ],
    )]);
    let out_const = run(&ir_const_idx, Some(side("elf", "aarch64")));
    let txt_const = text(&out_const);
    assert!(txt_const.contains("/* tail call */"), "{txt_const}");
    assert!(!txt_const.contains("__jump_indirect"), "{txt_const}");
}

/// `x9 = 0; loop { if (x9 != 0) break; body; x9 = 1; } x16 = *x1; br x16`
/// on AArch64: the stack pointer at the jump is the join at the loop's head
/// of its entry value and of what `body` leaves.
fn loop_then_jump(body: Vec<Effect>) -> FunctionIr {
    use crate::decompile::ssa_build::tests::{based, branch, load};
    use crate::ir::Aarch64Condition;

    let jump = |target: u64| branch(target, None);
    let leave = Effect::Aarch64Branch {
        target: 0x30,
        condition: Aarch64Condition::Zero {
            value: read("x9"),
            negate: true,
        },
    };
    let mut turn = body;
    turn.extend([write("x9", constant(1)), jump(0x10)]);
    function(vec![
        block(0x00, &[0x10], vec![write("x9", constant(0)), jump(0x10)]),
        block(0x10, &[0x30, 0x20], vec![leave, jump(0x20)]),
        block(0x20, &[0x10], turn),
        block(
            0x30,
            &[],
            vec![write("x16", load(based("x1", 0))), jump_to("x16")],
        ),
    ])
}

#[test]
fn an_aarch64_jump_after_a_loop_that_pushes_and_pops_is_a_tail_call_under_use_types() {
    use crate::decompile::emit::tests::run_profile;
    use crate::decompile::profile::{current, without_use_types};
    use crate::decompile::ssa_build::tests::{based, load, store};

    // The push of the link register and its pop, as a routine read in
    // place of its call (`outlined`) makes them.
    let push_and_pop = loop_then_jump(vec![
        write("sp", add(read("sp"), constant(u64::MAX - 15))),
        store(based("sp", 0), read("x30")),
        write("x30", load(based("sp", 0))),
        write("sp", add(read("sp"), constant(16))),
    ]);
    let output = run_profile(&push_and_pop, Some(side("elf", "aarch64")), current());
    let joined = text(&output);
    assert!(joined.contains("/* tail call */"), "{joined}");
    assert!(!joined.contains("__jump_indirect"), "{joined}");
    // Without the use-types layer the join is not followed.
    let output = run_profile(
        &push_and_pop,
        Some(side("elf", "aarch64")),
        without_use_types(current()),
    );
    let before = text(&output);
    assert!(before.contains("__jump_indirect"), "{before}");

    // A turn of the loop that leaves the stack pointer lower, or as a value
    // it loaded: at the jump it is no longer the caller's.
    for body in [
        vec![write("sp", add(read("sp"), constant(u64::MAX - 15)))],
        vec![write("sp", load(based("x2", 0)))],
    ] {
        let ir = loop_then_jump(body);
        let output = run_profile(&ir, Some(side("elf", "aarch64")), current());
        let left = text(&output);
        assert!(left.contains("__jump_indirect"), "{left}");
        assert!(!left.contains("tail call"), "{left}");
    }
}

#[test]
fn a_resolver_thunk_whose_slots_may_change_stays_an_indirect_jump() {
    use crate::decompile::ssa_build::tests::{based, store};
    let current = crate::decompile::profile::current();
    // The resolver is given an address of the frame: it may write the slots.
    let given = resolver_thunk(add(read("rsp"), constant(0x30)), Vec::new());
    // A store between the call and the reloads writes a slot.
    let written = resolver_thunk(
        constant(0x5000),
        vec![store(based("rsp", 0x38), constant(7))],
    );
    for ir in [given, written] {
        let output =
            crate::decompile::emit::tests::run_profile(&ir, Some(side("pe", "x86_64")), current);
        let text = text(&output);
        assert!(text.contains("__jump_indirect"), "{text}");
        assert!(!text.contains("tail call"), "{text}");
    }
}
