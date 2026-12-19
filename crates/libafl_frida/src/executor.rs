use alloc::rc::Rc;
use core::{
    cell::RefCell,
    ffi::c_void,
    fmt::{self, Debug, Formatter},
    marker::PhantomData,
    ptr,
};
#[cfg(all(windows, not(test)))]
use std::process::abort;

use frida_gum::{
    Gum, MemoryRange, NativePointer,
    stalker::{NoneEventSink, Stalker},
};
#[cfg(windows)]
use libafl::executors::{hooks::inprocess::InProcessHooks, inprocess::HasInProcessHooks};
use libafl::{
    Error,
    executors::{Executor, ExitKind, HasObservers, InProcessExecutor},
    inputs::{Input, ToTargetBytesConverter},
    observers::ObserversTuple,
    state::{HasCurrentTestcase, HasExecutions, HasSolutions},
};
use libafl_bolts::tuples::RefIndexable;

#[cfg(not(test))]
use crate::asan::errors::AsanErrors;
use crate::helper::{FridaInstrumentationHelper, FridaRuntimeTuple};
#[cfg(windows)]
use crate::windows_hooks::initialize;

/// The [`FridaInProcessExecutor`] is an [`Executor`] that executes the target in the same process, usinig [`frida`](https://frida.re/) for binary-only instrumentation.
pub struct FridaInProcessExecutor<'a, EM, H, I, OT, RT, S, Z> {
    base: InProcessExecutor<EM, H, I, OT, S, Z>,
    /// `thread_id` for the Stalker
    thread_id: Option<u32>,
    /// Frida's dynamic rewriting engine
    stalker: Stalker,
    /// User provided callback for instrumentation
    helper: Rc<RefCell<FridaInstrumentationHelper<'a, RT>>>,
    followed: bool,
    /// Code address at which Stalker starts honouring its exclusions, see
    /// [`FridaInProcessExecutor::with_activation_target`]
    activation_target: Option<usize>,
    phantom: PhantomData<&'a u8>,
}

impl<EM, H, I, OT, RT, S, Z> Debug for FridaInProcessExecutor<'_, EM, H, I, OT, RT, S, Z>
where
    OT: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FridaInProcessExecutor")
            .field("base", &self.base)
            .field("helper", &self.helper.borrow_mut())
            .field("followed", &self.followed)
            .finish_non_exhaustive()
    }
}

impl<EM, H, I, OT, RT, S, Z> Executor<EM, I, S, Z>
    for FridaInProcessExecutor<'_, EM, H, I, OT, RT, S, Z>
where
    H: FnMut(&I) -> ExitKind,
    I: Input,
    S: HasExecutions + HasCurrentTestcase<I> + HasSolutions<I>,
    OT: ObserversTuple<I, S>,
    RT: FridaRuntimeTuple,
    Z: ToTargetBytesConverter<I, S>,
{
    /// Instruct the target about the input and run
    #[inline]
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        let target_bytes = fuzzer.convert_to_target_bytes(state, input);
        self.helper.borrow_mut().pre_exec(&target_bytes)?;
        if self.helper.borrow_mut().stalker_enabled() {
            if !(self.followed) {
                self.followed = true;
                let helper_binding = self.helper.borrow_mut();
                let transformer = helper_binding.transformer();
                if let Some(thread_id) = self.thread_id {
                    self.stalker.follow::<NoneEventSink>(
                        thread_id.try_into().unwrap(),
                        transformer,
                        None,
                    );
                } else {
                    self.stalker.follow_me::<NoneEventSink>(transformer, None);
                    self.stalker.deactivate();
                }
            }
            // We removed the fuzzer from the stalked ranges,
            // but we need to pass the harness entry point
            // so that Stalker knows to pick it despite the module being excluded
            let harness_fn_ref: &H = self.base.harness();
            let ptr: *const H = ptr::from_ref::<H>(harness_fn_ref);
            let target = self.activation_target.unwrap_or(ptr as usize);
            log::info!("Activating Stalker for {target:#x}");
            self.stalker.activate(NativePointer(target as *mut c_void));
        }
        let res = self.base.run_target(fuzzer, state, mgr, input);
        if self.helper.borrow_mut().stalker_enabled() {
            self.stalker.deactivate();
        }

        #[cfg(not(test))]
        unsafe {
            if !AsanErrors::get_mut_blocking().is_empty() {
                log::error!("Crashing target as it had ASan errors");
                libc::raise(libc::SIGABRT);
                #[cfg(windows)]
                abort();
            }
        }
        self.helper.borrow_mut().post_exec(&target_bytes)?;
        res
    }
}

impl<EM, H, I, OT, RT, S, Z> HasObservers for FridaInProcessExecutor<'_, EM, H, I, OT, RT, S, Z> {
    type Observers = OT;
    #[inline]
    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        self.base.observers()
    }

    #[inline]
    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        self.base.observers_mut()
    }
}

impl<'a, EM, H, I, OT, RT, S, Z> FridaInProcessExecutor<'a, EM, H, I, OT, RT, S, Z>
where
    RT: FridaRuntimeTuple,
{
    /// Creates a new [`FridaInProcessExecutor`].
    pub fn new(
        gum: &'a Gum,
        base: InProcessExecutor<EM, H, I, OT, S, Z>,
        helper: Rc<RefCell<FridaInstrumentationHelper<'a, RT>>>,
    ) -> Self {
        FridaInProcessExecutor::with_target_bytes_converter(gum, base, helper, None)
    }

    /// Creates a new [`FridaInProcessExecutor`] tracking the given `thread_id`.
    pub fn on_thread(
        gum: &'a Gum,
        base: InProcessExecutor<EM, H, I, OT, S, Z>,
        helper: Rc<RefCell<FridaInstrumentationHelper<'a, RT>>>,
        thread_id: u32,
    ) -> Self {
        FridaInProcessExecutor::with_target_bytes_converter(gum, base, helper, Some(thread_id))
    }
}

impl<'a, EM, H, I, OT, RT, S, Z> FridaInProcessExecutor<'a, EM, H, I, OT, RT, S, Z>
where
    RT: FridaRuntimeTuple,
{
    /// Creates a new [`FridaInProcessExecutor`].
    pub fn with_target_bytes_converter(
        gum: &'a Gum,
        base: InProcessExecutor<EM, H, I, OT, S, Z>,
        helper: Rc<RefCell<FridaInstrumentationHelper<'a, RT>>>,
        thread_id: Option<u32>,
    ) -> Self {
        let mut stalker = Stalker::new(gum);
        let ranges = helper.borrow_mut().ranges().clone();
        for module in frida_gum::Process::obtain(gum).enumerate_modules() {
            let range = module.range();
            if (range.base_address().0 as usize)
                < Self::with_target_bytes_converter as *const () as usize
                && (Self::with_target_bytes_converter as *const () as usize as u64)
                    < range.base_address().0 as u64 + range.size() as u64
            {
                log::info!(
                    "Fuzzer range: {:x}-{:x}",
                    range.base_address().0 as u64,
                    range.base_address().0 as u64 + range.size() as u64
                );
                // Exclude the fuzzer from the stalked ranges, it is really unnecessary and harmfull.
                // Otherwise, Stalker starts messing with our hooks and their callbacks
                // wrecking havoc and causing deadlocks
                stalker.exclude(&MemoryRange::new(
                    NativePointer(range.base_address().0),
                    range.size(),
                ));
                break;
            }
        }

        log::info!(
            "disable_excludes: {:}",
            helper.borrow_mut().disable_excludes
        );
        if !helper.borrow_mut().disable_excludes {
            #[cfg(target_pointer_width = "64")]
            let range_end = u64::MAX;
            #[cfg(target_pointer_width = "32")]
            let range_end = u32::MAX as u64;
            for range in ranges.gaps(&(0..range_end)) {
                log::info!("excluding range: {:x}-{:x}", range.start, range.end);
                stalker.exclude(&MemoryRange::new(
                    NativePointer(range.start as *mut c_void),
                    usize::try_from(range.end - range.start).unwrap_or_else(|err| {
                        panic!("Address out of usize range: {range:?} - {err}")
                    }),
                ));
            }
        }

        #[cfg(windows)]
        initialize(gum);

        Self {
            base,
            thread_id,
            stalker,
            helper,
            followed: false,
            activation_target: None,
            phantom: PhantomData,
        }
    }

    /// Sets the code address at which Stalker starts honouring its exclusions.
    ///
    /// The executor excludes the fuzzer module and every range that is not instrumented,
    /// then activates Stalker before calling the harness. Stalker ignores exclusions until
    /// execution reaches the activation target, so this should be the first instrumented
    /// code the harness calls, such as the target function. By default the address of the
    /// harness object is used, which is never executed, so the exclusions never apply and
    /// Stalker also follows the runtime hooks, the fuzzer and system libraries.
    #[must_use]
    pub fn with_activation_target(mut self, target: *const c_void) -> Self {
        self.activation_target = Some(target as usize);
        self
    }
}

#[cfg(windows)]
impl<'a, EM, H, I, OT, RT, S, Z> HasInProcessHooks<I, S>
    for FridaInProcessExecutor<'a, EM, H, I, OT, RT, S, Z>
where
    H: FnMut(&I) -> ExitKind,
    S: HasSolutions<I> + HasCurrentTestcase<I> + HasExecutions,
    I: Input,
    OT: ObserversTuple<I, S>,
    RT: FridaRuntimeTuple,
{
    /// the timeout handler
    #[inline]
    fn inprocess_hooks(&self) -> &InProcessHooks<I, S> {
        &self.base.hooks().0
    }

    /// the timeout handler
    #[inline]
    fn inprocess_hooks_mut(&mut self) -> &mut InProcessHooks<I, S> {
        &mut self.base.hooks_mut().0
    }
}
