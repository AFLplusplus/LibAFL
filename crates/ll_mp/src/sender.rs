//! Sending end of a unidirectional LLMP shared-memory channel.

use alloc::{vec, vec::Vec};
#[cfg(feature = "std")]
use core::num::NonZeroU64;
use core::{cell::Cell, cmp::max, hint, mem::size_of, ptr, sync::atomic::Ordering};
#[cfg(all(debug_assertions, feature = "llmp_debug", feature = "std"))]
use std::backtrace::Backtrace;
#[cfg(feature = "std")]
use std::env;

use libafl_core::{ClientId, Error, format};
use shmem_providers::{ShMem, ShMemDescription, ShMemProvider};

#[cfg(doc)]
use crate::LlmpClient;
use crate::{
    BrokerId, EOP_MSG_SIZE, ExpectedPage, FIRST_PAGE_SEQ, Flags, LLMP_CFG_ALIGNNMENT,
    LLMP_CFG_INITIAL_MAP_SIZE, LLMP_CFG_MAX_PENDING_UNREAD_PAGES, LLMP_FLAG_INITIALIZED,
    LLMP_MAX_ALLOC_BUF_LEN, LLMP_PAGE_HEADER_LEN, LLMP_SLOW_RECEIVER_PANIC, LLMP_TAG_END_OF_PAGE,
    LLMP_TAG_EXITING, LLMP_TAG_NEW_SHM_CLIENT, LLMP_TAG_UNINITIALIZED, LLMP_TAG_UNSET,
    LlmpDescription, LlmpMsg, LlmpPage, LlmpPageLink, LlmpSharedMap, MessageId,
    PAGE_DEINITIALIZED_MAGIC, PAGE_INITIALIZED_MAGIC, PageInitMode, PageRetention, Tag,
    checked_msg_page_offset, llmp_msg_buf_mut_ptr, llmp_msg_in_map, llmp_next_msg_ptr_checked,
    llmp_pad_len, llmp_page_init, next_shmem_size,
};
#[cfg(feature = "std")]
use crate::{
    NULL_ENV_STR, UnlinkPolicy,
    anchor::{LlmpAnchorMap, OpenedAnchor, PruneTiming, UnlinkSenderState, generate_channel_id},
    msg_offset_from_env,
    transport::{register_sender_over_tcp, tcp_connect_broker},
};

/// Per-policy runtime state owned by [`LlmpSender`].
#[derive(Debug)]
pub(crate) enum RetentionState<SHM> {
    KeepForever,
    /// Pages that all receivers have left, kept for reuse when still large enough so the OS does
    /// not have to zero and tear down pages on every rollover.
    PruneWhenDrained {
        unused_shmem_cache: Vec<LlmpSharedMap<SHM>>,
    },
    #[cfg(feature = "std")]
    UnlinkAfter(UnlinkSenderState<SHM>),
}

/// Sending end on a (unidirectional) sharedmap channel
#[derive(Debug)]
pub struct LlmpSender<SHM, SP> {
    /// ID of this sender.
    pub(crate) id: ClientId,
    /// Ref to the last message this sender sent on the last page.
    /// If null, a new page (just) started.
    pub(crate) last_msg_sent: *const LlmpMsg,
    /// A vec of page wrappers, each containing an initialized [`ShMem`]
    pub(crate) out_shmems: Vec<LlmpSharedMap<SHM>>,
    /// Policy and associated state controlling how sealed pages are retained, recycled, or unlinked.
    pub(crate) retention: RetentionState<SHM>,
    /// Sequence number assigned to the next allocated data page.
    pub(crate) next_page_seq: u64,
    /// True, if we allocatd a message, but didn't call [`Self::send()`] yet
    pub(crate) has_unsent_message: bool,
    /// Set when the current active page was exported via `to_env` or [`Self::describe`] for restart.
    pub(crate) handed_off: Cell<bool>,
    /// Type-erased `SP::release_shmem` hook so [`Drop`] needs no trait bounds on `LlmpSender`.
    pub(crate) release_fn: fn(&mut SP, &mut SHM),
    /// The sharedmem provider to get new sharaed maps if we're full
    pub(crate) shmem_provider: SP,
}

impl<SHM, SP> Drop for LlmpSender<SHM, SP> {
    fn drop(&mut self) {
        // Release active/sealed data pages before retention metadata so an anchor outlives them.
        if !self.handed_off.get() {
            for mut map in self.out_shmems.drain(..) {
                (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
            }
        }
        match &mut self.retention {
            RetentionState::KeepForever => {}
            RetentionState::PruneWhenDrained { unused_shmem_cache } => {
                for mut map in unused_shmem_cache.drain(..) {
                    (self.release_fn)(&mut self.shmem_provider, &mut map.shmem);
                }
            }
            #[cfg(feature = "std")]
            RetentionState::UnlinkAfter(state) => {
                debug_assert!(!self.handed_off.get());
                if let Some(mut cached) = state.reusable_page.take() {
                    (self.release_fn)(&mut self.shmem_provider, &mut cached.shmem);
                }
                (self.release_fn)(&mut self.shmem_provider, &mut state.anchor.shmem);
            }
        }
    }
}

/// An actor on the sending part of the shared map
impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
    SP: ShMemProvider<ShMem = SHM>,
{
    fn from_parts(
        id: ClientId,
        shmem_provider: SP,
        first_map: LlmpSharedMap<SHM>,
        retention: RetentionState<SHM>,
        next_page_seq: u64,
    ) -> Self {
        Self {
            id,
            last_msg_sent: ptr::null_mut(),
            out_shmems: vec![first_map],
            retention,
            next_page_seq,
            has_unsent_message: false,
            handed_off: Cell::new(false),
            release_fn: SP::release_shmem,
            shmem_provider,
        }
    }

    /// Create a new [`LlmpSender`] using a given [`ShMemProvider`], `id`, and [`PageRetention`].
    pub fn new(
        mut shmem_provider: SP,
        id: ClientId,
        retention: PageRetention,
    ) -> Result<Self, Error> {
        enum RetentionPlan {
            KeepForever,
            PruneWhenDrained,
            #[cfg(feature = "std")]
            UnlinkAfter {
                policy: UnlinkPolicy,
                channel_id: NonZeroU64,
            },
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender {:#?}",
            std::process::id(),
            id
        );
        let plan = match retention {
            PageRetention::KeepForever => RetentionPlan::KeepForever,
            PageRetention::PruneWhenDrained => RetentionPlan::PruneWhenDrained,
            #[cfg(feature = "std")]
            PageRetention::UnlinkAfter(policy) => {
                policy.validate()?;
                RetentionPlan::UnlinkAfter {
                    policy,
                    channel_id: generate_channel_id(),
                }
            }
        };
        let channel_id = match &plan {
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { channel_id, .. } => Some(*channel_id),
            RetentionPlan::KeepForever | RetentionPlan::PruneWhenDrained => None,
        };
        let first_map = LlmpSharedMap::new_with_identity(
            id,
            channel_id,
            FIRST_PAGE_SEQ,
            shmem_provider.new_shmem(LLMP_CFG_INITIAL_MAP_SIZE)?,
        );
        let (first_map, retention) = match plan {
            RetentionPlan::KeepForever => (first_map, RetentionState::KeepForever),
            RetentionPlan::PruneWhenDrained => (
                first_map,
                RetentionState::PruneWhenDrained {
                    unused_shmem_cache: Vec::new(),
                },
            ),
            #[cfg(feature = "std")]
            RetentionPlan::UnlinkAfter { policy, channel_id } => {
                let mut first_map = first_map;
                let initial_link =
                    LlmpPageLink::from_description(FIRST_PAGE_SEQ, first_map.description());
                let state =
                    UnlinkSenderState::new(&mut shmem_provider, policy, channel_id, initial_link)
                        .inspect_err(|_| shmem_provider.release_shmem(&mut first_map.shmem))?;
                (first_map, RetentionState::UnlinkAfter(state))
            }
        };

        Ok(Self::from_parts(
            id,
            shmem_provider,
            first_map,
            retention,
            FIRST_PAGE_SEQ + 1,
        ))
    }

    /// Connect to a broker on `port` and register a sender-only channel without mapping or
    /// joining the broker's broadcast page.
    #[cfg(feature = "std")]
    pub fn create_attach_to_tcp(shmem_provider: SP, port: u16) -> Result<Self, Error> {
        let mut handshake = tcp_connect_broker(port)?;
        let mut sender = Self::new(shmem_provider, ClientId(0), PageRetention::PruneWhenDrained)?;
        register_sender_over_tcp(&mut handshake.stream, &mut sender)?;
        Ok(sender)
    }

    /// Reattach to a vacant `out_shmem`, to with a previous sender stored the information in an env before.
    #[cfg(feature = "std")]
    pub fn on_existing_from_env(mut shmem_provider: SP, env_name: &str) -> Result<Self, Error> {
        let msg_sent_offset = msg_offset_from_env(env_name)?;
        let client_id = Self::client_id_from_env(env_name)?.unwrap_or_default();
        let existing = shmem_provider.existing_from_env(env_name)?;
        let mut ret = Self::on_existing_shmem(shmem_provider, existing, msg_sent_offset)?;
        ret.id = client_id;
        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_from_env {:#?}",
            std::process::id(),
            ret.id
        );
        Ok(ret)
    }

    /// Reattach to a vacant `out_shmem`.
    /// It is essential, that the receiver (or someone else) keeps a pointer to this map
    /// else reattach will get a new, empty page, from the OS, or fail.
    pub fn on_existing_shmem(
        mut shmem_provider: SP,
        current_out_shmem: SHM,
        last_msg_sent_offset: Option<u64>,
    ) -> Result<Self, Error> {
        #[cfg(feature = "std")]
        let current_out_shmem = match LlmpAnchorMap::try_open(current_out_shmem) {
            Ok(OpenedAnchor::Anchor(mut anchor)) => {
                shmem_provider.release_shmem(&mut anchor.shmem);
                return Err(Error::illegal_argument(
                    "Cannot attach LlmpSender to an LLMP anchor page",
                ));
            }
            Ok(OpenedAnchor::NotAnchor(shm)) => shm,
            Err(rejected) => return Err(rejected.release_into(&mut shmem_provider)),
        };
        let out_shmem =
            LlmpSharedMap::try_existing_matching(current_out_shmem, ExpectedPage::Unanchored)
                .map_err(|rejected| rejected.release_into(&mut shmem_provider))?;
        let expected_size_total = out_shmem.map_size - LLMP_PAGE_HEADER_LEN;
        // # Safety
        // `out_shmem` was validated as an initialized non-anchored `LlmpPage` above.
        let (size_used, client_id, page_seq) = unsafe {
            let page = out_shmem.page();
            (
                (*page).size_used,
                (*page).sender_id,
                (*page).page_seq.load_relaxed(),
            )
        };
        // Construct `Self` before validating header fields so `Drop` releases `out_shmem` on `Err`.
        let mut sender = Self::from_parts(
            client_id,
            shmem_provider,
            out_shmem,
            // drop pages to the broker if it already read them
            RetentionState::PruneWhenDrained {
                unused_shmem_cache: Vec::new(),
            },
            0,
        );
        sender.next_page_seq = page_seq
            .checked_add(1)
            .ok_or_else(|| Error::illegal_state("LLMP sender page_seq overflow"))?;
        if size_used > expected_size_total || !size_used.is_multiple_of(align_of::<LlmpMsg>()) {
            return Err(Error::illegal_state(format!(
                "Corrupted LLMP sender page size_used ({size_used} / {expected_size_total})"
            )));
        }
        if let Some(offset) = last_msg_sent_offset {
            sender.last_msg_sent = sender.out_shmems[0].msg_from_offset(offset)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::info!(
            "PID: {:#?} Initializing LlmpSender from on_existing_shmem {:#?}",
            std::process::id(),
            client_id
        );
        Ok(sender)
    }

    /// For non zero-copy, we want to get rid of old pages with duplicate messages in the client
    /// eventually. This function sees if we can deallocate older pages.
    /// The broker would have informed us by setting the safe_to_unmap-flag.
    pub(crate) unsafe fn prune_old_pages(&mut self) {
        unsafe {
            // Exclude the current page; load `left` before `joined` (both Acquire) to avoid ABA.
            let old_pages = self.out_shmems.split_last_mut().unwrap().1;
            let mut unmap_until_excl = 0;
            for map in &*old_pages {
                let page = map.page();
                let left = (*page).receivers_left_count.load(Ordering::Acquire);
                if left == 0 {
                    break;
                }
                let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                debug_assert!(
                    left <= joined,
                    "LLMP page has more leaves ({left}) than joins ({joined})"
                );
                if joined != left {
                    break;
                }
                unmap_until_excl += 1;
            }

            if unmap_until_excl == 0
                && old_pages
                    .iter()
                    .filter(|map| (*map.page()).receivers_joined_count.load(Ordering::Acquire) == 0)
                    .count()
                    >= LLMP_CFG_MAX_PENDING_UNREAD_PAGES
            {
                // Looks like nobody is listening to our pages anymore! :/
                // The n old pages have not been touched yet.
                // We send one last information to the broker before quitting, if space remains on the current page.
                if !self.has_unsent_message
                    && let Some(msg) = self.alloc_next_if_space(0)
                {
                    (*msg).tag = LLMP_SLOW_RECEIVER_PANIC;
                    (*msg).flags = LLMP_FLAG_INITIALIZED;
                    self.send(msg, true).unwrap();
                }
                panic!(
                    "The receiver/broker could not process our sent llmp messages in time. Either we're sending too many messages too fast, the broker got stuck, or it crashed. Giving up."
                );
            }

            // Remove all maps that all receivers have left, move them to our unused pages cache.
            let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention
            else {
                return;
            };
            unused_shmem_cache.reserve(unmap_until_excl);
            for mut map in self.out_shmems.drain(..unmap_until_excl) {
                let page = map.page_mut();
                assert!(
                    (*page).magic.load_acquire() == PAGE_INITIALIZED_MAGIC,
                    "LLMP: Tried to free uninitialized shared map at addr {:#}!",
                    page as usize
                );
                (*page).magic.store_clear_release(PAGE_DEINITIALIZED_MAGIC);

                #[cfg(feature = "llmp_debug")]
                log::debug!("Moving unused map to cache: {map:?} {:x?}", map.page());
                unused_shmem_cache.push(map);
            }
        }
    }

    /// Unlink and drop sealed pages eligible for eviction under [`PageRetention::UnlinkAfter`].
    ///
    /// Returns the number of evicted pages. Inline fast path avoids an out-of-line call in
    /// `broker_once` for non-unlinking policies or when no sealed page can be evicted.
    #[cfg(feature = "std")]
    #[inline]
    pub fn prune_expired_pages(&mut self) -> usize {
        let RetentionState::UnlinkAfter(state) = &mut self.retention else {
            return 0;
        };
        if self.out_shmems.len().saturating_sub(1) <= state.policy.min_retained_pages {
            return 0;
        }
        state.prune_expired(
            &mut self.shmem_provider,
            &mut self.out_shmems,
            None,
            PruneTiming::Current,
        )
    }

    /// Grab an unused `LlmpSharedMap` from `unused_shmem_cache` or allocate a new map,
    /// if no suitable maps could be found.
    pub(crate) unsafe fn new_or_unused_shmem(
        &mut self,
        sender_id: ClientId,
        page_seq: u64,
        next_min_shmem_size: usize,
    ) -> Result<LlmpSharedMap<SHM>, Error> {
        unsafe {
            if let RetentionState::PruneWhenDrained { unused_shmem_cache } = &mut self.retention {
                // Find a cached shared map that all receivers have left (`left` loaded before `joined`).
                while let Some(pos) = unused_shmem_cache.iter().position(|cached_shmem| {
                    let page = cached_shmem.page();
                    let left = (*page).receivers_left_count.load(Ordering::Acquire);
                    let joined = (*page).receivers_joined_count.load(Ordering::Acquire);
                    debug_assert!(joined >= left);
                    left != 0 && joined == left
                }) {
                    let mut cached_shmem = unused_shmem_cache.swap_remove(pos);
                    if cached_shmem.map_size < next_min_shmem_size {
                        // Too small for `PruneWhenDrained` (allocation sizes never shrink there).
                        #[cfg(feature = "llmp_debug")]
                        log::info!("Dropping too small shmem {cached_shmem:?}");
                        self.shmem_provider.release_shmem(&mut cached_shmem.shmem);
                        continue;
                    }
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Returning cached shmem {cached_shmem:?}");
                    cached_shmem.page = llmp_page_init(
                        &mut cached_shmem.shmem,
                        sender_id,
                        None,
                        page_seq,
                        PageInitMode::Fresh,
                    );
                    return Ok(cached_shmem);
                }
            }

            // No cached maps that fit our need, let's allocate a new one.
            Ok(LlmpSharedMap::new_with_identity(
                sender_id,
                None,
                page_seq,
                self.shmem_provider.new_shmem(next_min_shmem_size)?,
            ))
        }
    }

    /// listener about it using a EOP message.
    #[cold]
    #[inline(never)]
    pub(crate) unsafe fn handle_out_eop(
        &mut self,
        #[cfg(feature = "std")] pending_alloc: usize,
        #[cfg(not(feature = "std"))] _pending_alloc: usize,
    ) -> Result<(), Error> {
        unsafe {
            #[cfg(all(feature = "llmp_debug", feature = "std"))]
            {
                #[cfg(debug_assertions)]
                let bt = Backtrace::capture();
                #[cfg(not(debug_assertions))]
                let bt = "<n/a (release)>";
                let shm = self.out_shmems.last().unwrap();
                log::info!(
                    "LLMP_DEBUG: End of page reached for map {} with len {}, sending EOP, bt: {:?}",
                    shm.id,
                    shm.map_size,
                    bt
                );
            }

            let new_page_seq = self.next_page_seq;
            let after_page_seq = new_page_seq
                .checked_add(1)
                .ok_or_else(|| Error::illegal_state("LLMP sender exhausted u64 page_seq"))?;

            // Read metadata from the active page (never evicted by pruning).
            let old_map = self.out_shmems.last().unwrap().page();
            let old_max_alloc = (*old_map).max_alloc_size;
            let old_sender_id = (*old_map).sender_id;

            #[cfg(feature = "std")]
            let mut sealed_at_now = None;
            let mut new_map_shmem = match &mut self.retention {
                #[cfg(feature = "std")]
                RetentionState::UnlinkAfter(state) => {
                    let now = std::time::Instant::now();
                    sealed_at_now = Some(now);
                    // Evict expired or over-cap pages accounting for the active page being sealed
                    // so a sole-owner page is reused immediately without an extra spare segment.
                    let evicted = state.prune_expired(
                        &mut self.shmem_provider,
                        &mut self.out_shmems,
                        Some(now),
                        PruneTiming::BeforeSeal,
                    );
                    if evicted > 0 {
                        log::debug!("LLMP unlinked {evicted} expired page(s) before EOP");
                    }
                    // Size strictly from the pending allocation (floored at
                    // `LLMP_CFG_INITIAL_MAP_SIZE`) so one large message never latches huge pages.
                    let next_min_shmem_size = next_shmem_size(pending_alloc);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    state.take_or_alloc(
                        &mut self.shmem_provider,
                        old_sender_id,
                        new_page_seq,
                        next_min_shmem_size,
                    )?
                }
                RetentionState::KeepForever | RetentionState::PruneWhenDrained { .. } => {
                    if matches!(self.retention, RetentionState::PruneWhenDrained { .. }) {
                        #[cfg(feature = "llmp_debug")]
                        log::debug!("LLMP DEBUG: pruning old pages");
                        self.prune_old_pages();
                    }
                    let next_min_shmem_size = next_shmem_size(old_max_alloc);
                    #[cfg(feature = "llmp_debug")]
                    log::info!("Next min ShMem Size {next_min_shmem_size}");
                    let mut map =
                        self.new_or_unused_shmem(old_sender_id, new_page_seq, next_min_shmem_size)?;
                    // Allocations may never shrink for non-unlinking senders:
                    // keep track of the max message size we allocated across maps.
                    (*map.page_mut()).max_alloc_size = old_max_alloc;
                    map
                }
            };
            let new_map = new_map_shmem.page_mut();

            #[cfg(feature = "llmp_debug")]
            log::info!("got new map at: {new_map:?}, max alloc: {old_max_alloc:?}");

            // New maps always start with 0 as message id -> No messages yet.
            (*new_map).current_msg_id.store(0, Ordering::Release);

            /* On the old map, place a last message linking to the new map for the clients
             * to consume */
            let out = self
                .alloc_eop()
                .inspect_err(|_| self.shmem_provider.release_shmem(&mut new_map_shmem.shmem))?;

            llmp_msg_buf_mut_ptr(out)
                .cast::<LlmpPageLink>()
                .write_unaligned(LlmpPageLink::from_description(
                    new_page_seq,
                    new_map_shmem.description(),
                ));

            /* Send the last msg (the EOP message) on the old buf */
            self.send(out, true)
                .inspect_err(|_| self.shmem_provider.release_shmem(&mut new_map_shmem.shmem))?;

            // Set the new page as current page.
            self.out_shmems.push(new_map_shmem);
            self.next_page_seq = after_page_seq;
            // We never sent a msg on the new buf */
            self.last_msg_sent = ptr::null_mut();
            self.handed_off.set(false);

            #[cfg(feature = "std")]
            if let (RetentionState::UnlinkAfter(state), Some(now)) =
                (&mut self.retention, sealed_at_now)
            {
                state.sealed_at.push(now);
                let evicted = state.prune_expired(
                    &mut self.shmem_provider,
                    &mut self.out_shmems,
                    Some(now),
                    PruneTiming::Current,
                );
                if evicted > 0 {
                    log::debug!("LLMP unlinked {evicted} expired page(s) after EOP");
                }
            }

            Ok(())
        }
    }

    /// Allocates the next space on this sender page
    pub fn alloc_next(&mut self, buf_len: usize) -> Result<*mut LlmpMsg, Error> {
        if buf_len > LLMP_MAX_ALLOC_BUF_LEN {
            return Err(Error::illegal_argument(format!(
                "Requested LLMP message size {buf_len} exceeds maximum {LLMP_MAX_ALLOC_BUF_LEN}"
            )));
        }
        if let Some(msg) = unsafe { self.alloc_next_if_space(buf_len) } {
            return Ok(msg);
        }

        /* no more space left! We'll have to start a new page */
        let pending_alloc = size_of::<LlmpMsg>() + buf_len + LLMP_CFG_ALIGNNMENT;
        unsafe {
            self.handle_out_eop(pending_alloc)?;
        }

        #[cfg(feature = "llmp_debug")]
        log::debug!("Handled out eop");

        match unsafe { self.alloc_next_if_space(buf_len) } {
            Some(msg) => Ok(msg),
            None => Err(Error::unknown(format!(
                "Error allocating {buf_len} bytes in shmap"
            ))),
        }
    }

    /// Cancel send of the next message, this allows us to allocate a new message without sending this one.
    /// # Safety
    /// They msg pointer may no longer be used after `cancel_send`
    pub unsafe fn cancel_send(&mut self, msg: *mut LlmpMsg) {
        unsafe {
            assert!(
                self.has_unsent_message,
                "cancel_send called with no unsent message"
            );
            let map = self.out_shmems.last_mut().unwrap();
            assert!(
                llmp_msg_in_map(map, msg),
                "cancel_send msg {msg:p} is misaligned or out of current map"
            );
            let page = map.page_mut();
            let padded = usize::try_from((*msg).buf_len_padded)
                .expect("invalid buf_len_padded in cancel_send");
            let step = padded
                .checked_add(size_of::<LlmpMsg>())
                .expect("cancel_send size overflow");
            (*msg).tag = LLMP_TAG_UNSET;
            (*page).size_used = (*page)
                .size_used
                .checked_sub(step)
                .expect("cancel_send size_used underflow");
            self.has_unsent_message = false;
        }
    }

    /// Shrinks the allocated [`LlmpMsg`] to a given size.
    ///
    /// # Safety
    /// The msg pointer will be dereferenced, if it's not `null`.
    pub unsafe fn shrink_alloced(
        &mut self,
        msg: *mut LlmpMsg,
        shrinked_len: usize,
    ) -> Result<(), Error> {
        unsafe {
            if msg.is_null() {
                return Err(Error::illegal_argument("Null msg passed to shrink_alloced"));
            } else if !self.has_unsent_message {
                return Err(Error::illegal_state(
                    "Called shrink_alloced, but the msg was not unsent",
                ));
            }

            let map = self.out_shmems.last_mut().unwrap();
            let Some(msg_off) = checked_msg_page_offset(map, msg) else {
                return Err(Error::illegal_argument(
                    "shrink_alloced msg is misaligned or not in current map",
                ));
            };
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let old_len_padded = usize::try_from((*msg).buf_len_padded)
                .ok()
                .filter(|&p| p <= size_total)
                .ok_or_else(|| {
                    Error::illegal_state("Corrupted buf_len_padded in shrink_alloced")
                })?;
            let old_buf_len = (*msg).buf_len;
            // Make sure the end of our msg is aligned.
            let buf_len_padded = (shrinked_len <= old_len_padded)
                .then(|| llmp_pad_len(msg as usize, shrinked_len))
                .filter(|&padded| padded <= old_len_padded)
                .ok_or_else(|| {
                    Error::illegal_argument(format!(
                        "Cannot shrink msg of size {old_buf_len} (padded: {old_len_padded}) to {shrinked_len}"
                    ))
                })?;
            if msg_off
                .checked_add(size_of::<LlmpMsg>() * 2)
                .and_then(|o| o.checked_add(buf_len_padded))
                .is_none_or(|end| end > map.map_size)
            {
                return Err(Error::illegal_argument(
                    "shrink_alloced trailing sentinel exceeds map bounds",
                ));
            }

            let page = map.page_mut();
            let size_used = (*page).size_used;
            let new_size_used = size_used
                .checked_sub(old_len_padded)
                .and_then(|s| s.checked_add(buf_len_padded))
                .filter(|&s| {
                    s.checked_add(size_of::<LlmpMsg>())
                        .is_some_and(|e| e <= size_total)
                })
                .ok_or_else(|| {
                    Error::illegal_state("Corrupted page size_used in shrink_alloced")
                })?;

            (*msg).buf_len = shrinked_len as u64;
            (*msg).buf_len_padded = buf_len_padded as u64;
            (*page).size_used = new_size_used;
            let next_msg = msg.byte_add(size_of::<LlmpMsg>() + buf_len_padded);
            (*next_msg).tag = LLMP_TAG_UNSET;

            Ok(())
        }
    }

    /// Allocates a message of the given size, tags it, and sends it off.
    pub fn send_buf(&mut self, tag: Tag, buf: &[u8]) -> Result<(), Error> {
        self.send_buf_with_flags(tag, LLMP_FLAG_INITIALIZED, buf)
    }

    /// Send a `buf` with the given `flags`.
    pub fn send_buf_with_flags(&mut self, tag: Tag, flags: Flags, buf: &[u8]) -> Result<(), Error> {
        // Make sure we don't reuse already allocated tags
        if tag == LLMP_TAG_NEW_SHM_CLIENT
            || tag == LLMP_TAG_END_OF_PAGE
            || tag == LLMP_TAG_UNINITIALIZED
            || tag == LLMP_TAG_UNSET
        {
            return Err(Error::unknown(format!(
                "Reserved tag supplied to send_buf ({tag:?})"
            )));
        }

        unsafe {
            let msg = self.alloc_next(buf.len())?;
            (*msg).tag = tag;
            (*msg).flags = flags;
            buf.as_ptr()
                .copy_to_nonoverlapping(llmp_msg_buf_mut_ptr(msg), buf.len());
            self.send(msg, true)
        }
    }

    /// Create this client on an existing map from the given description.
    /// Acquired with [`LlmpSender::describe`].
    pub fn on_existing_from_description(
        mut shmem_provider: SP,
        description: &LlmpDescription,
    ) -> Result<Self, Error> {
        let existing = shmem_provider.shmem_from_description(description.shmem)?;
        Self::on_existing_shmem(shmem_provider, existing, description.last_message_offset)
    }

    /// Send information that this client is exiting.
    /// The other side may free up all allocated memory.
    /// We are no longer allowed to send anything afterwards.
    pub fn send_exiting(&mut self) -> Result<(), Error> {
        self.handed_off.set(false);
        self.send_buf(LLMP_TAG_EXITING, &[])
    }
}

impl<SHM, SP> LlmpSender<SHM, SP>
where
    SHM: ShMem,
{
    /// ID of this sender.
    #[must_use]
    pub fn id(&self) -> ClientId {
        self.id
    }

    /// Borrow the underlying shared-memory provider.
    #[must_use]
    #[inline]
    pub const fn shmem_provider(&self) -> &SP {
        &self.shmem_provider
    }

    /// Set the ID of this sender.
    pub fn set_id(&mut self, id: ClientId) {
        self.id = id;
    }

    /// Description of the entry-point shared map that new receivers should attach to.
    ///
    /// Returns the permanent anchor page when using `PageRetention::UnlinkAfter`,
    /// and the oldest currently retained data page otherwise.
    #[must_use]
    pub fn initial_shmem_description(&self) -> ShMemDescription {
        #[cfg(feature = "std")]
        if let RetentionState::UnlinkAfter(state) = &self.retention {
            return state.anchor.description();
        }
        self.out_shmems.first().unwrap().description()
    }

    /// Completely reset the current sender map.
    /// Afterwards, no receiver should read from it at a different location.
    /// This is only useful if all connected llmp parties start over, for example after a crash.
    ///
    /// # Panics
    /// Panics if called on a `PageRetention::UnlinkAfter` sender, whose pages are initialized
    /// once and never reset in place while receivers may probe them.
    ///
    /// # Safety
    /// Only safe if you really really restart the page on everything connected
    /// No receiver should read from this page at a different location.
    pub unsafe fn reset(&mut self) {
        #[cfg(feature = "std")]
        assert!(
            !matches!(self.retention, RetentionState::UnlinkAfter(_)),
            "LlmpSender::reset is not supported for PageRetention::UnlinkAfter"
        );
        unsafe {
            let current_out_shmem = self.out_shmems.last_mut().unwrap();
            let page_seq = (*current_out_shmem.page()).page_seq.load_relaxed();
            current_out_shmem.page = llmp_page_init(
                &mut current_out_shmem.shmem,
                self.id,
                None,
                page_seq,
                PageInitMode::Reinit,
            );
            self.last_msg_sent = ptr::null_mut();
            self.has_unsent_message = false;
            self.handed_off.set(false);
        }
    }

    /// Reads the stored sender / client id for the given `env_name` (by appending `_CLIENT_ID`).
    /// If the content of the env is `_NULL`, returns [`Option::None`].
    #[cfg(feature = "std")]
    #[inline]
    fn client_id_from_env(env_name: &str) -> Result<Option<ClientId>, Error> {
        let client_id_str = env::var(format!("{env_name}_CLIENT_ID"))?;
        Ok(if client_id_str == NULL_ENV_STR {
            None
        } else {
            Some(ClientId(client_id_str.parse()?))
        })
    }

    /// Writes the `id` to an env var
    #[cfg(feature = "std")]
    fn client_id_to_env(env_name: &str, id: ClientId) {
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { env::set_var(format!("{env_name}_CLIENT_ID"), format!("{}", id.0)) };
    }

    /// Store the info to this sender to env.
    /// A new client can reattach to it using [`LlmpSender::on_existing_from_env()`].
    ///
    /// # Safety
    /// Writes to env variables and may only be done single-threaded.
    #[cfg(feature = "std")]
    pub unsafe fn to_env(&self, env_name: &str) -> Result<(), Error> {
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot export an UnlinkAfter LlmpSender to env for restart",
            ));
        }
        unsafe {
            let current_out_shmem = self.out_shmems.last().unwrap();
            current_out_shmem.write_to_env(env_name);
            Self::client_id_to_env(env_name, self.id);
            current_out_shmem.msg_to_env(self.last_msg_sent, env_name)?;
        }
        self.handed_off.set(true);
        Ok(())
    }

    /// Waits for this sender to be save to unmap.
    /// If a receiver is involved, this function should always be called.
    pub fn await_safe_to_unmap_blocking(&self) {
        #[cfg(feature = "std")]
        let mut ctr = 0_u16;
        loop {
            if self.safe_to_unmap() {
                return;
            }
            hint::spin_loop();
            // We log that we're looping -> see when we're blocking.
            #[cfg(feature = "std")]
            {
                ctr = ctr.wrapping_add(1);
                if ctr == 0 {
                    log::info!("Awaiting safe_to_unmap_blocking");
                }
            }
        }
    }

    /// If we are allowed to unmap this sender's current page.
    ///
    /// Always returns `true` under `PageRetention::UnlinkAfter`, because anchored receivers do
    /// not increment `receivers_joined_count` and rely on OS mapping reference counts instead.
    pub fn safe_to_unmap(&self) -> bool {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return true;
        }
        let current_out_shmem = self.out_shmems.last().unwrap();
        unsafe {
            (*current_out_shmem.page())
                .receivers_joined_count
                .load(Ordering::Acquire)
                >= 1
        }
    }

    /// For debug purposes: Mark save to unmap, even though it might not have been read by a receiver yet.
    /// # Safety
    /// If this method is called, the page may be unmapped before it is read by any receiver.
    pub unsafe fn mark_safe_to_unmap(&mut self) {
        unsafe {
            let page = self.out_shmems.last_mut().unwrap().page_mut();
            LlmpPage::receiver_joined(page);
            LlmpPage::receiver_left(page);
        }
    }

    /// Intern: Special allocation function for `EOP` messages (and nothing else!)
    /// The normal alloc will fail if there is not enough space for `buf_len_padded + EOP`
    /// So if [`Self::alloc_next`] fails, create new page if necessary, use this function,
    /// place `EOP`, commit `EOP`, reset, alloc again on the new space.
    pub(crate) unsafe fn alloc_eop(&mut self) -> Result<*mut LlmpMsg, Error> {
        unsafe {
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            let last_msg = self.last_msg_sent;
            let size_used = (*page).size_used;
            assert!(
                size_used.is_multiple_of(align_of::<LlmpMsg>())
                    && size_used.saturating_add(EOP_MSG_SIZE) <= size_total,
                "PROGRAM ABORT : BUG: EOP does not fit or size_used misaligned! page {page:?}, size_used {size_used}, size_total {size_total}"
            );

            let ret: *mut LlmpMsg = if last_msg.is_null() {
                page.byte_add(LLMP_PAGE_HEADER_LEN + size_used)
                    .cast::<LlmpMsg>()
            } else {
                llmp_next_msg_ptr_checked(map, last_msg, EOP_MSG_SIZE)?
            };
            assert!(
                !self.has_unsent_message && (*ret).tag != LLMP_TAG_UNINITIALIZED,
                "Did not call send() on last message!"
            );

            let eop_len = size_of::<LlmpPageLink>() as u64;
            (*ret).buf_len = eop_len;

            // We don't need to pad the EOP message: it'll always be the last in this page.
            (*ret).buf_len_padded = eop_len;
            let next_id = if last_msg.is_null() {
                MessageId((*page).current_msg_id.load(Ordering::Relaxed) + 1)
            } else {
                MessageId((*last_msg).message_id.0 + 1)
            };
            (*ret).broker = BrokerId(0);
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = next_id;
            (*ret).tag = LLMP_TAG_END_OF_PAGE;
            (*page).size_used = size_used + EOP_MSG_SIZE;
            Ok(ret)
        }
    }

    /// Intern: Will return a ptr to the next msg buf, or None if map is full.
    /// Never call [`Self::alloc_next`] without either sending or cancelling the last allocated message for this page!
    /// There can only ever be up to one message allocated per page at each given time.
    unsafe fn alloc_next_if_space(&mut self, buf_len: usize) -> Option<*mut LlmpMsg> {
        debug_assert!(buf_len <= LLMP_MAX_ALLOC_BUF_LEN);
        unsafe {
            let map = self.out_shmems.last_mut().unwrap();
            let size_total = map.map_size - LLMP_PAGE_HEADER_LEN;
            let page = map.page_mut();
            let last_msg = self.last_msg_sent;

            assert!(
                !self.has_unsent_message,
                "Called alloc without calling send inbetween"
            );

            #[cfg(feature = "llmp_debug")]
            log::info!(
                "Allocating {} bytes on page {:?} / map {:?} (last msg: {:?})",
                buf_len,
                page,
                map.id.as_str(),
                last_msg
            );

            let size_used = (*page).size_used;
            assert!(
                size_used <= size_total && size_used.is_multiple_of(align_of::<LlmpMsg>()),
                "Corrupted LLMP page size_used ({size_used} / {size_total}) on page {page:p}"
            );

            let msg_addr = (page as usize) + LLMP_PAGE_HEADER_LEN + size_used;
            // Make sure the end of our msg is aligned.
            let buf_len_padded = llmp_pad_len(msg_addr, buf_len);
            let alloc_padded = size_of::<LlmpMsg>() + buf_len_padded;

            #[cfg(feature = "llmp_debug")]
            log::trace!(
                "{page:p} size_used={size_used:x} buf_len_padded={buf_len_padded:x} EOP_MSG_SIZE={EOP_MSG_SIZE:x} size_total={size_total}"
            );

            // For future allocs, keep track of the maximum (aligned) alloc size we used
            (*page).max_alloc_size = max((*page).max_alloc_size, alloc_padded);

            // We need enough space for the current page size_used + payload + padding
            if alloc_padded + EOP_MSG_SIZE > size_total - size_used {
                #[cfg(feature = "llmp_debug")]
                log::info!("LLMP: Page full.");
                return None;
            }

            let ret = page
                .byte_add(LLMP_PAGE_HEADER_LEN + size_used)
                .cast::<LlmpMsg>();

            /* We need to start with 1 for ids, as current message id is initialized
             * with 0... */
            let next_msg_id = if last_msg.is_null() {
                MessageId((*page).current_msg_id.load(Ordering::Relaxed) + 1)
            } else {
                let last_id = (*last_msg).message_id;
                if (*page).current_msg_id.load(Ordering::Relaxed) == last_id.0 {
                    MessageId(last_id.0 + 1)
                } else {
                    /* Oops, wrong usage! */
                    panic!(
                        "BUG: The current message never got committed using send! (page->current_msg_id {:?}, last_msg->message_id: {last_id:?})",
                        &raw const (*page).current_msg_id,
                    );
                }
            };
            (*ret).broker = BrokerId(0);
            (*ret).flags = LLMP_FLAG_INITIALIZED;
            (*ret).message_id = next_msg_id;
            (*ret).buf_len = buf_len as u64;
            (*ret).buf_len_padded = buf_len_padded as u64;
            (*page).size_used = size_used + alloc_padded;

            let next_sentinel = ret.byte_add(alloc_padded);
            (*next_sentinel).tag = LLMP_TAG_UNSET;
            (*ret).tag = LLMP_TAG_UNINITIALIZED;

            self.has_unsent_message = true;

            Some(ret)
        }
    }

    /// Commit the message last allocated by [`Self::alloc_next`] to the queue.
    /// After commiting, the msg shall no longer be altered!
    /// It will be read by the consuming threads (`broker->clients` or `client->broker`)
    /// If `overwrite_client_id` is `false`, the message's `sender` won't be touched (for broker forwarding)
    #[inline(never)] // Not inlined to make cpu-level reodering (hopefully?) improbable
    pub(crate) unsafe fn send(
        &mut self,
        msg: *mut LlmpMsg,
        overwrite_client_id: bool,
    ) -> Result<(), Error> {
        unsafe {
            assert!(
                !ptr::addr_eq(self.last_msg_sent, msg),
                "Message sent twice!"
            );
            let map = self.out_shmems.last_mut().unwrap();
            if !llmp_msg_in_map(map, msg) {
                return Err(Error::unknown(format!(
                    "Llmp Message {msg:?} is null or not in current page"
                )));
            }
            assert!(
                (*msg).tag != LLMP_TAG_UNSET,
                "No tag set on message with id {:?}",
                (*msg).message_id
            );
            // A client gets the sender id assigned to by the broker during the initial handshake.
            if overwrite_client_id {
                (*msg).sender = self.id;
            }
            let page = map.page_mut();

            let mid = (*page).current_msg_id.load(Ordering::Relaxed) + 1;
            (*msg).message_id.0 = mid;

            // Make sure all things have been written to the page, and commit the message to the page
            (*page).current_msg_id.store(mid, Ordering::Release);

            self.last_msg_sent = msg;
            self.has_unsent_message = false;

            log::debug!(
                "[{} - {:#x}] Send message with id {}",
                self.id.0,
                ptr::from_ref::<Self>(self) as u64,
                mid
            );

            Ok(())
        }
    }

    /// Snapshot this [`LlmpSender`]'s descriptor without transferring ownership.
    ///
    /// Unlike [`Self::describe`], this leaves the live sender responsible for releasing its shared
    /// memory on normal [`Drop`], making it suitable for periodic OOM-recovery checkpoints.
    pub fn snapshot_description(&self) -> Result<LlmpDescription, Error> {
        #[cfg(feature = "std")]
        if matches!(self.retention, RetentionState::UnlinkAfter(_)) {
            return Err(Error::illegal_state(
                "Cannot describe an UnlinkAfter LlmpSender for restart",
            ));
        }
        let map = self.out_shmems.last().unwrap();
        let last_message_offset = if self.last_msg_sent.is_null() {
            None
        } else {
            Some(unsafe { map.msg_to_offset(self.last_msg_sent) }?)
        };
        Ok(LlmpDescription {
            shmem: map.description(),
            last_message_offset,
            #[cfg(feature = "std")]
            anchor: None,
        })
    }

    /// Describe this [`LlmpClient`] in a way that it can be restored later, using [`Self::on_existing_from_description`].
    pub fn describe(&self) -> Result<LlmpDescription, Error> {
        let desc = self.snapshot_description()?;
        self.handed_off.set(true);
        Ok(desc)
    }
}
