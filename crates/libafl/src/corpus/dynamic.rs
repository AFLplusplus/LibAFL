//! Dynamic corpus that allows users to switch corpus types at runtime.

use core::{cell::RefCell, marker::PhantomData};

use libafl_bolts::Error;
use serde::{Deserialize, Serialize};

use crate::corpus::{Corpus, CorpusId, Testcase};

/// An dynamic corpus type accepting two types of corpus at runtime. This helps rustc better
/// reason about the bounds compared to dyn objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DynamicCorpus<C1, C2, I> {
    /// Corpus1 implementation
    Corpus1(C1, PhantomData<I>),
    /// Corpus2 implementation
    Corpus2(C2, PhantomData<I>),
}

impl<C1, C2, I> DynamicCorpus<C1, C2, I>
where
    C1: Corpus<I>,
    C2: Corpus<I>,
{
    /// Create a `DynamicCorpus` with Corpus1 variant.
    pub fn corpus1(c: C1) -> Self {
        Self::Corpus1(c, PhantomData)
    }

    /// Create a `DynamicCorpus` with Corpus2 variant.
    pub fn corpus2(c: C2) -> Self {
        Self::Corpus2(c, PhantomData)
    }
}

macro_rules! dispatch_dynamic {
    ($self:expr, $method:ident($($arg:expr),*)) => {
        match $self {
            Self::Corpus1(c, _) => c.$method($($arg),*),
            Self::Corpus2(c, _) => c.$method($($arg),*),
        }
    };
}

impl<C1, C2, I> Corpus<I> for DynamicCorpus<C1, C2, I>
where
    C1: Corpus<I>,
    C2: Corpus<I>,
{
    fn peek_free_id(&self) -> CorpusId {
        dispatch_dynamic!(self, peek_free_id())
    }
    fn add(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        dispatch_dynamic!(self, add(testcase))
    }
    fn add_disabled(&mut self, testcase: Testcase<I>) -> Result<CorpusId, Error> {
        dispatch_dynamic!(self, add_disabled(testcase))
    }
    fn cloned_input_for_id(&self, idx: CorpusId) -> Result<I, Error>
    where
        I: Clone,
    {
        dispatch_dynamic!(self, cloned_input_for_id(idx))
    }
    fn count(&self) -> usize {
        dispatch_dynamic!(self, count())
    }
    fn count_all(&self) -> usize {
        dispatch_dynamic!(self, count_all())
    }
    fn count_disabled(&self) -> usize {
        dispatch_dynamic!(self, count_disabled())
    }
    fn current(&self) -> &Option<CorpusId> {
        dispatch_dynamic!(self, current())
    }
    fn current_mut(&mut self) -> &mut Option<CorpusId> {
        dispatch_dynamic!(self, current_mut())
    }
    fn first(&self) -> Option<CorpusId> {
        dispatch_dynamic!(self, first())
    }
    fn get(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        dispatch_dynamic!(self, get(id))
    }
    fn get_from_all(&self, id: CorpusId) -> Result<&RefCell<Testcase<I>>, Error> {
        dispatch_dynamic!(self, get_from_all(id))
    }
    fn is_empty(&self) -> bool {
        dispatch_dynamic!(self, is_empty())
    }
    fn last(&self) -> Option<CorpusId> {
        dispatch_dynamic!(self, last())
    }
    fn load_input_into(&self, testcase: &mut Testcase<I>) -> Result<(), Error> {
        dispatch_dynamic!(self, load_input_into(testcase))
    }
    fn next(&self, id: CorpusId) -> Option<CorpusId> {
        dispatch_dynamic!(self, next(id))
    }
    fn nth(&self, nth: usize) -> CorpusId {
        dispatch_dynamic!(self, nth(nth))
    }
    fn nth_from_all(&self, nth: usize) -> CorpusId {
        dispatch_dynamic!(self, nth_from_all(nth))
    }
    fn prev(&self, id: CorpusId) -> Option<CorpusId> {
        dispatch_dynamic!(self, prev(id))
    }
    fn remove(&mut self, id: CorpusId) -> Result<Testcase<I>, Error> {
        dispatch_dynamic!(self, remove(id))
    }
    fn replace(&mut self, idx: CorpusId, testcase: Testcase<I>) -> Result<Testcase<I>, Error> {
        dispatch_dynamic!(self, replace(idx, testcase))
    }
    fn store_input_from(&self, testcase: &Testcase<I>) -> Result<(), Error> {
        dispatch_dynamic!(self, store_input_from(testcase))
    }
}
