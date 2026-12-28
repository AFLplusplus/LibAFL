//! Feedback and metatadata for stderr and stdout.

use alloc::{borrow::Cow, string::String};

use libafl_bolts::{
    Named, impl_serdeany,
    tuples::{Handle, Handled, MatchName, MatchNameRef},
};
use serde::{Deserialize, Serialize};

use crate::{
    Error, HasMetadata,
    corpus::Testcase,
    feedbacks::{Feedback, StateInitializer},
    observers::{StdErrObserver, StdOutObserver},
};

macro_rules! define_stdio_feedback {
    (
        meta:
        $meta:ident,field:
        $field:ident,feedback:
        $feedback:ident,observer:
        $observer:ident,missing_msg:
        $missing_msg:literal,empty_msg:
        $empty_msg:literal,meta_doc:
        $meta_doc:literal,feedback_doc:
        $feedback_doc:literal,new_doc:
        $new_doc:literal $(,)?
    ) => {
        #[doc = $meta_doc]
        #[derive(Debug, Serialize, Deserialize)]
        pub struct $meta {
            $field: String,
        }

        impl_serdeany!($meta);

        #[doc = $feedback_doc]
        #[derive(Serialize, Deserialize, Debug, Clone)]
        pub struct $feedback {
            o_ref: Handle<$observer>,
        }

        impl<S> StateInitializer<S> for $feedback {}

        impl<EM, I, OT, S> Feedback<EM, I, OT, S> for $feedback
        where
            OT: MatchName,
        {
            #[cfg(feature = "track_hit_feedbacks")]
            fn last_result(&self) -> Result<bool, Error> {
                Ok(false)
            }

            #[inline]
            fn append_metadata(
                &mut self,
                _state: &mut S,
                _manager: &mut EM,
                observers: &OT,
                testcase: &mut Testcase<I>,
            ) -> Result<(), Error> {
                let observer = observers
                    .get(&self.o_ref)
                    .ok_or_else(|| Error::illegal_state($missing_msg))?;
                let buffer = observer
                    .output
                    .as_ref()
                    .ok_or_else(|| Error::illegal_state($empty_msg))?;
                let $field = String::from_utf8_lossy(buffer).into_owned();
                testcase.metadata_map_mut().insert($meta { $field });
                Ok(())
            }
        }

        impl Named for $feedback {
            #[inline]
            fn name(&self) -> &Cow<'static, str> {
                self.o_ref.name()
            }
        }

        impl $feedback {
            #[doc = $new_doc]
            #[must_use]
            pub fn new(observer: &$observer) -> Self {
                Self {
                    o_ref: observer.handle(),
                }
            }
        }
    };
}

define_stdio_feedback!(
    meta: StdOutMetadata,
    field: stdout,
    feedback: StdOutToMetadataFeedback,
    observer: StdOutObserver,
    missing_msg: "StdOutObserver is missing",
    empty_msg: "StdOutObserver has no stdout",
    meta_doc: "Metadata for [`StdOutToMetadataFeedback`].",
    feedback_doc: "Nop feedback that annotates stdout in the new testcase. The testcase is never interesting (use with an OR).",
    new_doc: "Creates a new [`StdOutToMetadataFeedback`].",
);

define_stdio_feedback!(
    meta: StdErrMetadata,
    field: stderr,
    feedback: StdErrToMetadataFeedback,
    observer: StdErrObserver,
    missing_msg: "StdErrObserver is missing",
    empty_msg: "StdErrObserver has no stderr",
    meta_doc: "Metadata for [`StdErrToMetadataFeedback`].",
    feedback_doc: "Nop feedback that annotates stderr in the new testcase. The testcase is never interesting (use with an OR).",
    new_doc: "Creates a new [`StdErrToMetadataFeedback`].",
);
