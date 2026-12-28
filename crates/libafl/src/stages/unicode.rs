//! Stages which analysis common to Unicode-style mutations

use alloc::{rc::Rc, vec::Vec};
use core::marker::PhantomData;

use bitvec::{bitvec, vec::BitVec};
use libafl_bolts::{Error, impl_serdeany};
use serde::{Deserialize, Serialize};

use crate::{
    HasMetadata,
    inputs::{BytesInput, HasTargetBytes},
    stages::{Restartable, Stage},
    state::{HasCorpus, HasCurrentTestcase},
};

/// Metadata which stores the list of pre-computed string-like ranges in the input
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct UnicodeIdentificationMetadata {
    ranges: Rc<Vec<(usize, BitVec)>>,
}

impl_serdeany!(UnicodeIdentificationMetadata);

impl UnicodeIdentificationMetadata {
    /// Creates a new [`struct@UnicodeIdentificationMetadata`].
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            ranges: Rc::new(extract_ranges(bytes)),
        }
    }

    /// The list of pre-computed string-like ranges in the input
    #[must_use]
    pub fn ranges(&self) -> &Vec<(usize, BitVec)> {
        self.ranges.as_ref()
    }
}

fn extract_ranges(bytes: &[u8]) -> Vec<(usize, BitVec)> {
    let mut ranges = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let (s, next_i) = match core::str::from_utf8(&bytes[i..]) {
            Ok(s) => (s, bytes.len()),
            Err(e) => {
                let valid = e.valid_up_to();
                (
                    core::str::from_utf8(&bytes[i..i + valid]).unwrap(),
                    i + valid + 1,
                )
            }
        };
        if !s.is_empty() {
            let mut entries = bitvec![0; s.len()];
            for (c_idx, _) in s.char_indices() {
                entries.set(c_idx, true);
            }
            ranges.push((i, entries));
        }
        i = next_i;
    }

    ranges
}

/// Stage which identifies potential strings in the provided input
#[derive(Debug)]
pub struct UnicodeIdentificationStage<I, S> {
    phantom: PhantomData<(I, S)>,
}

impl<I, S> Default for UnicodeIdentificationStage<I, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I, S> UnicodeIdentificationStage<I, S> {
    /// Create a new instance of the string identification stage
    #[must_use]
    pub fn new() -> Self {
        Self {
            phantom: PhantomData,
        }
    }
    fn identify_unicode_in_current_testcase(state: &mut S) -> Result<(), Error>
    where
        S: HasCurrentTestcase<I>,
        I: HasTargetBytes,
    {
        let mut tc = state.current_testcase_mut()?;
        if tc.has_metadata::<UnicodeIdentificationMetadata>() {
            return Ok(()); // skip recompute
        }

        let input = tc.load_input(state.corpus())?;

        let bytes = input.target_bytes();
        let metadata = UnicodeIdentificationMetadata::new(&bytes);
        tc.add_metadata(metadata);

        Ok(())
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for UnicodeIdentificationStage<BytesInput, S>
where
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput>,
{
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), Error> {
        UnicodeIdentificationStage::identify_unicode_in_current_testcase(state)
    }
}

impl<S> Restartable<S> for UnicodeIdentificationStage<BytesInput, S> {
    #[inline]
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // Stage does not run the target. No reset helper needed.
        Ok(true)
    }

    #[inline]
    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        // Stage does not run the target. No reset helper needed.
        Ok(())
    }
}
