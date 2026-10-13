// Copyright (C) 2026 FZI Forschungszentrum Informatik
// SPDX-License-Identifier: Apache-2.0
//! Tests for ReturnStack for VecStack

use crate::types::stack::ReturnStack;
use crate::types::stack::StaticStack;

macro_rules! underflow_test {
    ($n:ident, $stack_type:ty) => {
        #[test]
        fn $n() {
            let mut s: $stack_type = Default::default();
            s.reset(2).expect("Could not reset stack");
            assert_eq!(s.pop(), None);
            assert_eq!(s.depth(), 0);

            s.push(10);
            s.pop();
            assert_eq!(s.pop(), None);
        }
    };
}

macro_rules! return_stack_implementation {
    ($n:ident, $stack_type:ty) => {
        #[test]
        fn $n() {
            let mut s: $stack_type = Default::default();
            s.reset(3).expect("Could not reset stack");
            s.push(1);
            s.push(2);
            s.push(3);
            assert_eq!(s.depth(), 3);
            assert_eq!(s.max_depth(), 3);

            s.push(4);
            assert_eq!(s.depth(), 3);
            assert_eq!(s.pop(), Some(4));
            assert_eq!(s.pop(), Some(3));
            assert_eq!(s.pop(), Some(2));
            assert_eq!(s.pop(), None);
        }
    };
}

underflow_test!(static_stack_under, StaticStack<2>);
return_stack_implementation!(static_implementation, StaticStack<3>);

#[cfg(feature = "alloc")]
mod box_stack_test {
    use super::*;
    use crate::types::stack::BoxStack;

    return_stack_implementation!(boxstack_implementation, BoxStack);
    underflow_test!(boxstack_stack_under, BoxStack);
    #[test]
    fn test_box_return_stack() {
        let mut box_stack = BoxStack::default();
        box_stack.reset(3).expect("Could not reset stack");
        assert!(box_stack.pop().is_none(), "Expected box to be empty");
        box_stack.push(10);
        box_stack.push(555);
        box_stack.push(10000);

        assert_eq!(box_stack.pop(), Some(10000));
        assert_eq!(box_stack.pop(), Some(555));

        box_stack.push(35);
        assert_eq!(box_stack.pop(), Some(35));
        assert_eq!(box_stack.pop(), Some(10));
        assert_eq!(box_stack.pop(), None);
        assert_eq!(box_stack.pop(), None);
    }

    #[test]
    fn test_boxstack_zero_size() {
        BoxStack::default();
    }
}

#[test]
fn none_return_static() {
    let mut s = StaticStack::<2>::default();
    assert!(s.reset(3).is_err());
}
