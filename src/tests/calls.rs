// Copyright (C) 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Tests concerning behaviour around calls return

use super::*;

trace_test!(
    end_in_second_call,
    quicksort(),
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(2, 0),
        address: Some(payload::AddressInfo {
            address: 0x32-0x1c,
            notify: false,
            updiscon: false,
            iret: None,
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x8000007e, COMPRESSED),
        (0x80000080, COMPRESSED),
        (0x80000082, COMPRESSED),
        (0x80000084, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(1, 1),
        address: Some(payload::AddressInfo {
            address: 0x8a-0x32,
            notify: false,
            updiscon: false,
            iret: None,
        }),
    } => {
        (0x80000034, COMPRESSED),
        (0x80000036, Kind::new_jal(1, 0x1c-0x36)),
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86-0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED)
    }
);

trace_test!(
    end_in_second_call_iret,
    quicksort(),
    @implicit_return true
    @encode false
    @params {
        return_stack_size_p: 2
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(3, 1 << 2),
        address: Some(payload::AddressInfo {
            address: 0x8a-0x1c,
            notify: false,
            updiscon: false,
            iret: None,
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x8000007e, COMPRESSED),
        (0x80000080, COMPRESSED),
        (0x80000082, COMPRESSED),
        (0x80000084, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED),
        (0x80000034, COMPRESSED),
        (0x80000036, Kind::new_jal(1, 0x1c-0x36)),
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86-0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED)
    }
);

trace_test!(
    end_in_second_call_iret_ext,
    quicksort(),
    @implicit_return true
    @iret_version Extension
    @encode false
    @params {
        return_stack_size_p: 2
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(3, 1 << 2),
        address: Some(payload::AddressInfo {
            address: 0x8a-0x1c,
            notify: false,
            updiscon: false,
            iret: None,
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x8000007e, COMPRESSED),
        (0x80000080, COMPRESSED),
        (0x80000082, COMPRESSED),
        (0x80000084, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED),
        (0x80000034, COMPRESSED),
        (0x80000036, Kind::new_jal(1, 0x1c-0x36)),
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86-0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED)
    }
);

trace_test!(
    end_in_second_call_notify,
    quicksort(),
    @implicit_return true
    @encode false
    @params {
        return_stack_size_p: 2
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(3, 1 << 2),
        address: Some(payload::AddressInfo {
            address: 0x8a-0x1c,
            notify: true,
            updiscon: false,
            iret: None,
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x8000007e, COMPRESSED),
        (0x80000080, COMPRESSED),
        (0x80000082, COMPRESSED),
        (0x80000084, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED),
        (0x80000034, COMPRESSED),
        (0x80000036, Kind::new_jal(1, 0x1c-0x36)),
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86-0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED)
    }
);

trace_test!(
    after_return,
    quicksort(),
    @implicit_return true
    @encode false
    @params {
        return_stack_size_p: 2
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(2, 1 << 1),
        address: Some(payload::AddressInfo {
            address: 0x5e-0x1c,
            notify: false,
            updiscon: true,
            iret: Some(1),
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x80000052, UNCOMPRESSED),
        (0x80000056, COMPRESSED),
        (0x80000058, COMPRESSED),
        (0x8000005a, Kind::new_jal(1, 0xc2-0x5a)),
        (0x800000c2, UNCOMPRESSED),
        (0x800000c6, Kind::new_c_jr(1)),
        (0x8000005e, COMPRESSED)
    }
);

trace_test!(
    after_return_ext,
    quicksort(),
    @implicit_return true
    @iret_version Extension
    @encode false
    @params {
        return_stack_size_p: 2
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(2, 1 << 1),
        address: Some(payload::AddressInfo {
            address: 0x5e-0x1c,
            notify: false,
            updiscon: true,
            iret: Some(1),
        }),
    } => {
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e-0x4e)),
        (0x80000052, UNCOMPRESSED),
        (0x80000056, COMPRESSED),
        (0x80000058, COMPRESSED),
        (0x8000005a, Kind::new_jal(1, 0xc2-0x5a)),
        (0x800000c2, UNCOMPRESSED),
        (0x800000c6, Kind::new_c_jr(1)),
        (0x8000005e, COMPRESSED)
    }
);

trace_test!(
    recursion_iret,
    quicksort(),
    @implicit_return true
    @encode false
    @params {
        return_stack_size_p: 3
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(6, 1 << 4),
        address: Some(payload::AddressInfo {
            address: 0x32-0x1c,
            notify: false,
            updiscon: false,
            iret: Some(1),
        }),
    } => {
        [
            (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
            (0x80000026, COMPRESSED),
            (0x80000028, COMPRESSED),
            (0x8000002a, COMPRESSED),
            (0x8000002c, COMPRESSED),
            (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
            (0x80000042, COMPRESSED),
            (0x80000044, COMPRESSED),
            (0x80000046, COMPRESSED),
            (0x80000048, COMPRESSED),
            (0x8000004a, UNCOMPRESSED),
            (0x8000004e, Kind::new_bgeu(9, 18, 0x7e - 0x4e)),
            (0x8000007e, COMPRESSED),
            (0x80000080, COMPRESSED),
            (0x80000082, COMPRESSED),
            (0x80000084, Kind::new_c_jr(1)),
            (0x80000032, COMPRESSED),
            (0x80000034, COMPRESSED),
            (0x80000036, Kind::new_jal(1, 0x1c - 0x36)),
            (0x8000001c, UNCOMPRESSED);
            2
        ],
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86 - 0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED),
        (0x8000008c, COMPRESSED),
        (0x8000008e, Kind::new_bgeu(9, 18, 0xbc - 0x8e)),
        (0x800000bc, COMPRESSED),
        (0x800000be, COMPRESSED),
        (0x800000c0, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED)
    }
);

trace_test!(
    recursion_iret_ext,
    quicksort(),
    @implicit_return true
    @iret_version Extension
    @encode false
    @params {
        return_stack_size_p: 3
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(6, 1 << 4),
        address: Some(payload::AddressInfo {
            address: 0x32-0x1c,
            notify: false,
            updiscon: false,
            iret: Some(3),
        }),
    } => {
        [
            (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
            (0x80000026, COMPRESSED),
            (0x80000028, COMPRESSED),
            (0x8000002a, COMPRESSED),
            (0x8000002c, COMPRESSED),
            (0x8000002e, Kind::new_jal(1, 0x42-0x2e)),
            (0x80000042, COMPRESSED),
            (0x80000044, COMPRESSED),
            (0x80000046, COMPRESSED),
            (0x80000048, COMPRESSED),
            (0x8000004a, UNCOMPRESSED),
            (0x8000004e, Kind::new_bgeu(9, 18, 0x7e - 0x4e)),
            (0x8000007e, COMPRESSED),
            (0x80000080, COMPRESSED),
            (0x80000082, COMPRESSED),
            (0x80000084, Kind::new_c_jr(1)),
            (0x80000032, COMPRESSED),
            (0x80000034, COMPRESSED),
            (0x80000036, Kind::new_jal(1, 0x1c - 0x36)),
            (0x8000001c, UNCOMPRESSED);
            2
        ],
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20)),
        (0x80000024, Kind::new_c_j(0, 0x86 - 0x24)),
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED),
        (0x8000008c, COMPRESSED),
        (0x8000008e, Kind::new_bgeu(9, 18, 0xbc - 0x8e)),
        (0x800000bc, COMPRESSED),
        (0x800000be, COMPRESSED),
        (0x800000c0, Kind::new_c_jr(1)),
        (0x80000032, COMPRESSED)
    }
);

trace_test!(
    branchless_recursion_iret,
    simple_recursion(),
    @implicit_return true
    @encode false
    @params {
        return_stack_size_p: 3
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(4, 0x7),
        address: Some(payload::AddressInfo {
            address: 0x2e-0x1c,
            notify: false,
            updiscon: false,
            iret: Some(1),
        }),
    } => {
        [
            (0x80000020, Kind::new_bltu(5, 11, 0x34 - 0x20)),
            (0x80000024, COMPRESSED),
            (0x80000026, COMPRESSED),
            (0x80000028, COMPRESSED),
            (0x8000002a, Kind::new_jal(1, 0x1c - 0x2a)),
            (0x8000001c, UNCOMPRESSED);
            3
        ],
        (0x80000020, Kind::new_bltu(5, 11, 0x34 - 0x20)),
        (0x80000034, Kind::new_c_jr(1)),
        (0x8000002e, COMPRESSED),
        (0x80000030, COMPRESSED),
        (0x80000032, COMPRESSED),
        (0x80000034, Kind::new_c_jr(1)),
        (0x8000002e, COMPRESSED)
    }
);

trace_test!(
    branchless_recursion_iret_ext,
    simple_recursion(),
    @implicit_return true
    @iret_version Extension
    @encode false
    @params {
        return_stack_size_p: 3
    }
    start_packet(0x8000001c) => {
        (0x8000001c, Context::default()),
        (0x8000001c, UNCOMPRESSED)
    }
    payload::Branch {
        branch_map: branch::Map::new(4, 0x7),
        address: Some(payload::AddressInfo {
            address: 0x2e-0x1c,
            notify: false,
            updiscon: false,
            iret: Some(2),
        }),
    } => {
        [
            (0x80000020, Kind::new_bltu(5, 11, 0x34 - 0x20)),
            (0x80000024, COMPRESSED),
            (0x80000026, COMPRESSED),
            (0x80000028, COMPRESSED),
            (0x8000002a, Kind::new_jal(1, 0x1c - 0x2a)),
            (0x8000001c, UNCOMPRESSED);
            3
        ],
        (0x80000020, Kind::new_bltu(5, 11, 0x34 - 0x20)),
        (0x80000034, Kind::new_c_jr(1)),
        (0x8000002e, COMPRESSED),
        (0x80000030, COMPRESSED),
        (0x80000032, COMPRESSED),
        (0x80000034, Kind::new_c_jr(1)),
        (0x8000002e, COMPRESSED)
    }
);

fn quicksort() -> [(u64, instruction::Instruction); 66] {
    [
        // quicksort
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x26 - 0x20).into()),
        (0x80000024, Kind::new_c_j(0, 0x86 - 0x24).into()),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, COMPRESSED),
        (0x8000002c, COMPRESSED),
        (0x8000002e, Kind::new_jal(1, 0x42 - 0x2e).into()),
        (0x80000032, COMPRESSED),
        (0x80000034, COMPRESSED),
        (0x80000036, Kind::new_jal(1, 0x1c - 0x36).into()),
        (0x8000003a, COMPRESSED),
        (0x8000003c, COMPRESSED),
        (0x8000003e, COMPRESSED),
        (0x80000040, Kind::new_c_j(0, 0x1c - 0x40).into()),
        // partition
        (0x80000042, COMPRESSED),
        (0x80000044, COMPRESSED),
        (0x80000046, COMPRESSED),
        (0x80000048, COMPRESSED),
        (0x8000004a, UNCOMPRESSED),
        (0x8000004e, Kind::new_bgeu(9, 18, 0x7e - 0x4e).into()),
        (0x80000052, UNCOMPRESSED),
        (0x80000056, COMPRESSED),
        (0x80000058, COMPRESSED),
        (0x8000005a, Kind::new_jal(1, 0xc2 - 0x5a).into()),
        (0x8000005e, COMPRESSED),
        (0x80000060, Kind::new_c_bnez(10, 0x4e - 0x60).into()),
        (0x80000062, UNCOMPRESSED),
        (0x80000066, COMPRESSED),
        (0x80000068, COMPRESSED),
        (0x8000006a, Kind::new_jal(1, 0xc2 - 0x6a).into()),
        (0x8000006e, Kind::new_c_bnez(10, 0x74 - 0x6e).into()),
        (0x80000070, COMPRESSED),
        (0x80000072, Kind::new_c_j(0, 0x62 - 0x72).into()),
        (0x80000074, UNCOMPRESSED),
        (0x80000078, UNCOMPRESSED),
        (0x8000007c, Kind::new_c_j(0, 0x4e - 0x7c).into()),
        (0x8000007e, COMPRESSED),
        (0x80000080, COMPRESSED),
        (0x80000082, COMPRESSED),
        (0x80000084, Kind::new_c_jr(1).into()),
        // bubble_sort
        (0x80000086, COMPRESSED),
        (0x80000088, COMPRESSED),
        (0x8000008a, COMPRESSED),
        (0x8000008c, COMPRESSED),
        (0x8000008e, Kind::new_bgeu(9, 18, 0xbc - 0x8e).into()),
        (0x80000092, COMPRESSED),
        (0x80000094, COMPRESSED),
        (0x80000096, UNCOMPRESSED),
        (0x8000009a, Kind::new_blt(19, 18, 0x8e - 0x9a).into()),
        (0x8000009e, COMPRESSED),
        (0x800000a0, UNCOMPRESSED),
        (0x800000a4, COMPRESSED),
        (0x800000a6, COMPRESSED),
        (0x800000a8, COMPRESSED),
        (0x800000aa, Kind::new_jal(1, 0xc2 - 0xaa).into()),
        (0x800000ae, Kind::new_c_bnez(10, 0x9a - 0xae).into()),
        (0x800000b0, UNCOMPRESSED),
        (0x800000b4, UNCOMPRESSED),
        (0x800000b8, COMPRESSED),
        (0x800000ba, Kind::new_c_j(0, 0x9a - 0xba).into()),
        (0x800000bc, COMPRESSED),
        (0x800000be, COMPRESSED),
        (0x800000c0, Kind::new_c_jr(1).into()),
        // entries_lower_than
        (0x800000c2, UNCOMPRESSED),
        (0x800000c6, Kind::new_c_jr(1).into()),
    ]
}

fn simple_recursion() -> [(u64, instruction::Instruction); 10] {
    [
        (0x8000001c, UNCOMPRESSED),
        (0x80000020, Kind::new_bltu(5, 11, 0x34 - 0x20).into()),
        (0x80000024, COMPRESSED),
        (0x80000026, COMPRESSED),
        (0x80000028, COMPRESSED),
        (0x8000002a, Kind::new_jal(1, 0x1c - 0x2a).into()),
        (0x8000002e, COMPRESSED),
        (0x80000030, COMPRESSED),
        (0x80000032, COMPRESSED),
        (0x80000034, Kind::new_c_jr(1).into()),
    ]
}
