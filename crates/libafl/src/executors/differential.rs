//! Executor for differential fuzzing.
//!
//! It wraps two executors that will be run after each other with the same input.
//! In comparison to the [`crate::executors::CombinedExecutor`] it also runs the secondary executor in `run_target`.
use alloc::boxed::Box;
use core::{
    fmt::Debug,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};

use libafl_bolts::tuples::{MatchName, RefIndexable};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::HasTimeout;
use crate::{
    Error,
    executors::{Executor, ExitKind, HasObservers, SetTimeout},
    observers::{DifferentialObserversTuple, ObserversTuple},
};

const REPLACED_EXECUTORS_MSG: &str =
    "DiffExecutor inner executors were replaced via observers_mut()";

#[derive(Debug)]
enum ProxyObserversInner<A, B, OTA, OTB> {
    Live {
        primary: A,
        secondary: B,
    },
    Owned {
        primary: Box<OTA>,
        secondary: Box<OTB>,
    },
}

#[derive(Serialize)]
#[serde(rename = "ProxyObserversTuple")]
struct ProxyObserversTupleRef<'a, OTA, OTB, DOT> {
    primary: &'a OTA,
    secondary: &'a OTB,
    differential: &'a DOT,
}

#[derive(Deserialize)]
#[serde(rename = "ProxyObserversTuple")]
struct ProxyObserversTupleOwned<OTA, OTB, DOT> {
    primary: Box<OTA>,
    secondary: Box<OTB>,
    differential: DOT,
}

/// A [`DiffExecutor`] wraps a primary executor, forwarding its methods, and a secondary one
#[derive(Debug)]
pub struct DiffExecutor<A, B, DOT, I, OTA, OTB, S> {
    observers: ProxyObserversTuple<A, B, DOT, OTA, OTB>,
    phantom: PhantomData<(I, S)>,
}

impl<A, B, DOT, I, OTA, OTB, S> DiffExecutor<A, B, DOT, I, OTA, OTB, S> {
    /// Create a new `DiffExecutor`, wrapping the given `executor`s.
    pub fn new(primary: A, secondary: B, observers: DOT) -> Self {
        Self {
            observers: ProxyObserversTuple {
                inner: ProxyObserversInner::Live { primary, secondary },
                differential: observers,
            },
            phantom: PhantomData,
        }
    }

    /// Retrieve the primary `Executor` that is wrapped by this `DiffExecutor`.
    pub fn primary(&mut self) -> &mut A {
        match &mut self.observers.inner {
            ProxyObserversInner::Live { primary, .. } => primary,
            ProxyObserversInner::Owned { .. } => panic!("{REPLACED_EXECUTORS_MSG}"),
        }
    }

    /// Retrieve the secondary `Executor` that is wrapped by this `DiffExecutor`.
    pub fn secondary(&mut self) -> &mut B {
        match &mut self.observers.inner {
            ProxyObserversInner::Live { secondary, .. } => secondary,
            ProxyObserversInner::Owned { .. } => panic!("{REPLACED_EXECUTORS_MSG}"),
        }
    }
}

impl<A, B, DOT, EM, I, S, Z> Executor<EM, I, S, Z>
    for DiffExecutor<A, B, DOT, I, A::Observers, B::Observers, S>
where
    A: Executor<EM, I, S, Z> + HasObservers,
    B: Executor<EM, I, S, Z> + HasObservers,
    <A as HasObservers>::Observers: ObserversTuple<I, S>,
    <B as HasObservers>::Observers: ObserversTuple<I, S>,
    DOT: DifferentialObserversTuple<A::Observers, B::Observers, I, S> + MatchName,
{
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        let ProxyObserversInner::Live { primary, secondary } = &mut self.observers.inner else {
            return Err(Error::illegal_state(REPLACED_EXECUTORS_MSG));
        };
        let diff = &mut self.observers.differential;
        {
            let primary_obs = &mut *primary.observers_mut();
            diff.pre_observe_first_all(primary_obs)?;
            primary_obs.pre_exec_all(state, input)?;
        }
        let ret1 = primary.run_target(fuzzer, state, mgr, input)?;
        {
            let primary_obs = &mut *primary.observers_mut();
            primary_obs.post_exec_all(state, input, &ret1)?;
            diff.post_observe_first_all(primary_obs)?;
        }
        {
            let secondary_obs = &mut *secondary.observers_mut();
            diff.pre_observe_second_all(secondary_obs)?;
            secondary_obs.pre_exec_all(state, input)?;
        }
        let ret2 = secondary.run_target(fuzzer, state, mgr, input)?;
        {
            let secondary_obs = &mut *secondary.observers_mut();
            secondary_obs.post_exec_all(state, input, &ret2)?;
            diff.post_observe_second_all(secondary_obs)?;
        }
        if ret1 == ret2 {
            Ok(ret1)
        } else {
            // We found a diff in the exit codes!
            Ok(ExitKind::Diff {
                primary: ret1.into(),
                secondary: ret2.into(),
            })
        }
    }
}

impl<A, B, DOT, I, OTA, OTB, S> HasTimeout for DiffExecutor<A, B, DOT, I, OTA, OTB, S>
where
    A: HasTimeout,
    B: HasTimeout,
{
    #[inline]
    fn timeout(&self) -> core::time::Duration {
        let ProxyObserversInner::Live { primary, secondary } = &self.observers.inner else {
            panic!("{REPLACED_EXECUTORS_MSG}");
        };
        assert!(
            primary.timeout() == secondary.timeout(),
            "Primary and Secondary Executors have different timeouts!"
        );
        primary.timeout()
    }
}

impl<A, B, DOT, I, OTA, OTB, S> SetTimeout for DiffExecutor<A, B, DOT, I, OTA, OTB, S>
where
    A: SetTimeout,
    B: SetTimeout,
{
    #[inline]
    fn set_timeout(&mut self, timeout: core::time::Duration) {
        let ProxyObserversInner::Live { primary, secondary } = &mut self.observers.inner else {
            panic!("{REPLACED_EXECUTORS_MSG}");
        };
        primary.set_timeout(timeout);
        secondary.set_timeout(timeout);
    }
}

/// Proxy the observers of the inner executors
#[derive(Debug)]
pub struct ProxyObserversTuple<A, B, DOT, OTA, OTB> {
    inner: ProxyObserversInner<A, B, OTA, OTB>,
    differential: DOT,
}

impl<A, B, DOT, OTA, OTB> Serialize for ProxyObserversTuple<A, B, DOT, OTA, OTB>
where
    A: HasObservers<Observers = OTA>,
    B: HasObservers<Observers = OTB>,
    OTA: Serialize,
    OTB: Serialize,
    DOT: Serialize,
{
    fn serialize<S: Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        let (primary, secondary) = match &self.inner {
            ProxyObserversInner::Live { primary, secondary } => (
                primary.observers().into_inner(),
                secondary.observers().into_inner(),
            ),
            ProxyObserversInner::Owned { primary, secondary } => {
                (primary.as_ref(), secondary.as_ref())
            }
        };
        ProxyObserversTupleRef {
            primary,
            secondary,
            differential: &self.differential,
        }
        .serialize(se)
    }
}

impl<'de, A, B, DOT, OTA, OTB> Deserialize<'de> for ProxyObserversTuple<A, B, DOT, OTA, OTB>
where
    OTA: Deserialize<'de>,
    OTB: Deserialize<'de>,
    DOT: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let ProxyObserversTupleOwned {
            primary,
            secondary,
            differential,
        } = ProxyObserversTupleOwned::deserialize(de)?;
        Ok(Self {
            inner: ProxyObserversInner::Owned { primary, secondary },
            differential,
        })
    }
}

impl<A, B, DOT, OTA, OTB, I, S> ObserversTuple<I, S> for ProxyObserversTuple<A, B, DOT, OTA, OTB>
where
    A: HasObservers<Observers = OTA>,
    B: HasObservers<Observers = OTB>,
    OTA: MatchName,
    OTB: MatchName,
    DOT: DifferentialObserversTuple<OTA, OTB, I, S> + MatchName,
{
    #[inline]
    fn pre_exec_all(&mut self, state: &mut S, input: &I) -> Result<(), Error> {
        self.differential.pre_exec_all(state, input)
    }

    #[inline]
    fn post_exec_all(
        &mut self,
        state: &mut S,
        input: &I,
        exit_kind: &ExitKind,
    ) -> Result<(), Error> {
        self.differential.post_exec_all(state, input, exit_kind)
    }
}

impl<A, B, DOT, OTA, OTB> Deref for ProxyObserversTuple<A, B, DOT, OTA, OTB> {
    type Target = DOT;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.differential
    }
}

impl<A, B, DOT, OTA, OTB> DerefMut for ProxyObserversTuple<A, B, DOT, OTA, OTB> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.differential
    }
}

impl<A, B, DOT, OTA, OTB> MatchName for ProxyObserversTuple<A, B, DOT, OTA, OTB>
where
    A: HasObservers<Observers = OTA>,
    B: HasObservers<Observers = OTB>,
    OTA: MatchName,
    OTB: MatchName,
    DOT: MatchName,
{
    #[inline]
    #[expect(deprecated)]
    fn match_name<T>(&self, name: &str) -> Option<&T> {
        match &self.inner {
            ProxyObserversInner::Live { primary, secondary } => {
                if let Some(t) = primary.observers().into_inner().match_name::<T>(name) {
                    return Some(t);
                }
                if let Some(t) = secondary.observers().into_inner().match_name::<T>(name) {
                    return Some(t);
                }
            }
            ProxyObserversInner::Owned { primary, secondary } => {
                if let Some(t) = primary.match_name::<T>(name) {
                    return Some(t);
                }
                if let Some(t) = secondary.match_name::<T>(name) {
                    return Some(t);
                }
            }
        }
        self.differential.match_name::<T>(name)
    }

    #[inline]
    #[expect(deprecated)]
    fn match_name_mut<T>(&mut self, name: &str) -> Option<&mut T> {
        match &mut self.inner {
            ProxyObserversInner::Live { primary, secondary } => {
                if let Some(t) = primary
                    .observers_mut()
                    .into_inner()
                    .match_name_mut::<T>(name)
                {
                    return Some(t);
                }
                if let Some(t) = secondary
                    .observers_mut()
                    .into_inner()
                    .match_name_mut::<T>(name)
                {
                    return Some(t);
                }
            }
            ProxyObserversInner::Owned { primary, secondary } => {
                if let Some(t) = primary.match_name_mut::<T>(name) {
                    return Some(t);
                }
                if let Some(t) = secondary.match_name_mut::<T>(name) {
                    return Some(t);
                }
            }
        }
        self.differential.match_name_mut::<T>(name)
    }
}

impl<A, B, DOT, I, OTA, OTB, S> HasObservers for DiffExecutor<A, B, DOT, I, OTA, OTB, S>
where
    A: HasObservers<Observers = OTA>,
    B: HasObservers<Observers = OTB>,
    DOT: DifferentialObserversTuple<OTA, OTB, I, S> + MatchName,
    OTA: ObserversTuple<I, S>,
    OTB: ObserversTuple<I, S>,
{
    type Observers = ProxyObserversTuple<A, B, DOT, OTA, OTB>;

    #[inline]
    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        RefIndexable::from(&self.observers)
    }

    #[inline]
    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        RefIndexable::from(&mut self.observers)
    }
}

#[cfg(test)]
mod tests {
    use core::mem;

    use libafl_bolts::{
        ownedref::OwnedRef,
        tuples::{MatchName, RefIndexable, tuple_list},
    };

    use super::{DiffExecutor, ProxyObserversTuple};
    use crate::{
        executors::{Executor, ExitKind, HasObservers},
        observers::ValueObserver,
    };

    type SingleObs = (ValueObserver<'static, u32>, ());
    type TestProxy =
        ProxyObserversTuple<DummyExec<SingleObs>, DummyExec<SingleObs>, (), SingleObs, SingleObs>;

    #[derive(Debug)]
    struct DummyExec<OT> {
        observers: OT,
    }

    impl<OT> HasObservers for DummyExec<OT> {
        type Observers = OT;

        fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
            RefIndexable::from(&self.observers)
        }

        fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
            RefIndexable::from(&mut self.observers)
        }
    }

    impl<EM, I, S, Z, OT> Executor<EM, I, S, Z> for DummyExec<OT> {
        fn run_target(
            &mut self,
            _fuzzer: &mut Z,
            _state: &mut S,
            _mgr: &mut EM,
            _input: &I,
        ) -> Result<ExitKind, crate::Error> {
            Ok(ExitKind::Ok)
        }
    }

    fn assert_serde_owned<T: serde::Serialize + serde::de::DeserializeOwned>(_: &T) {}

    #[test]
    #[expect(deprecated)]
    fn test_diff_executor_safe_observers_replace_swap_and_serde() {
        let mut exec1: DiffExecutor<_, _, _, (), _, _, ()> = DiffExecutor::new(
            DummyExec {
                observers: tuple_list!(ValueObserver::new("p", OwnedRef::owned(11u32))),
            },
            DummyExec {
                observers: tuple_list!(ValueObserver::new("s", OwnedRef::owned(22u32))),
            },
            (),
        );
        let mut exec2: DiffExecutor<_, _, _, (), _, _, ()> = DiffExecutor::new(
            DummyExec {
                observers: tuple_list!(ValueObserver::new("p", OwnedRef::owned(33u32))),
            },
            DummyExec {
                observers: tuple_list!(ValueObserver::new("s", OwnedRef::owned(44u32))),
            },
            (),
        );

        // Consecutive shared borrows + JSON wire format parity.
        let obs1 = exec1.observers();
        let p1 = obs1.match_name::<ValueObserver<'static, u32>>("p").unwrap();
        let obs2 = exec1.observers();
        let s2 = obs2.match_name::<ValueObserver<'static, u32>>("s").unwrap();
        assert_eq!((*p1.get_ref(), *s2.get_ref()), (11, 22));

        let json = serde_json::to_string(&*obs1).unwrap();
        assert!(
            json.contains("\"primary\"")
                && json.contains("\"secondary\"")
                && json.contains("\"differential\"")
        );
        let from_json: TestProxy = serde_json::from_str(&json).unwrap();
        assert_eq!(
            *from_json
                .match_name::<ValueObserver<'static, u32>>("p")
                .unwrap()
                .get_ref(),
            11
        );

        let encoded = postcard::to_allocvec(&*obs1).unwrap();
        let decoded: TestProxy = postcard::from_bytes(&encoded).unwrap();

        // Swapping live observers across executors and dropping one must stay sound.
        mem::swap(&mut *exec1.observers_mut(), &mut *exec2.observers_mut());
        assert_eq!(
            *exec1
                .observers()
                .match_name::<ValueObserver<'static, u32>>("p")
                .unwrap()
                .get_ref(),
            33
        );
        drop(exec2);
        assert_eq!(
            *exec1
                .observers()
                .match_name::<ValueObserver<'static, u32>>("s")
                .unwrap()
                .get_ref(),
            44
        );

        // Replacing live observers with a deserialized Owned tuple and dropping exec1 must stay sound,
        // and calling run_target on the replaced executor returns an explicit Error instead of UB.
        let mut stolen = mem::replace(&mut *exec1.observers_mut(), decoded);
        assert!(exec1.run_target(&mut (), &mut (), &mut (), &()).is_err());
        drop(exec1);
        assert_eq!(
            *stolen
                .match_name::<ValueObserver<'static, u32>>("p")
                .unwrap()
                .get_ref(),
            33
        );
        stolen
            .match_name_mut::<ValueObserver<'static, u32>>("p")
            .unwrap()
            .set(99);
        assert_eq!(
            *stolen
                .match_name::<ValueObserver<'static, u32>>("p")
                .unwrap()
                .get_ref(),
            99
        );

        // Nested DiffExecutor + live run_target + DeserializeOwned bound check (as required by StdFuzzer).
        let mut nested: DiffExecutor<_, _, _, (), _, _, ()> = DiffExecutor::new(
            DiffExecutor::<_, _, _, (), _, _, ()>::new(
                DummyExec {
                    observers: tuple_list!(ValueObserver::new("np1", OwnedRef::owned(1u32))),
                },
                DummyExec {
                    observers: tuple_list!(ValueObserver::new("np2", OwnedRef::owned(2u32))),
                },
                (),
            ),
            DummyExec {
                observers: tuple_list!(ValueObserver::new("ns", OwnedRef::owned(3u32))),
            },
            (),
        );
        assert_eq!(
            nested.run_target(&mut (), &mut (), &mut (), &()).unwrap(),
            ExitKind::Ok
        );
        let nobs = nested.observers();
        assert_serde_owned(&*nobs);
        assert_eq!(
            *nobs
                .match_name::<ValueObserver<'static, u32>>("np2")
                .unwrap()
                .get_ref(),
            2
        );
        assert_eq!(
            *nobs
                .match_name::<ValueObserver<'static, u32>>("ns")
                .unwrap()
                .get_ref(),
            3
        );
    }
}
