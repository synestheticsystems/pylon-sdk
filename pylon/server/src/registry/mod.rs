//! What the server holds of who may act where: scopes and the people who are members of them,
//! callers' API keys, and stations' registrations; the listing of what each reaches; and how the
//! server comes to host applications.

pub(crate) mod hosting;
pub(crate) mod keys;
pub(crate) mod listing;
pub(crate) mod registrations;
pub(crate) mod scopes;
