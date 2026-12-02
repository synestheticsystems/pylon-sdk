//! What the server's parts share in reading and writing the node's records: the error of a
//! store that failed, how a query is written, how a record's other components are read, and
//! how a record is given another component or closed.

use std::time::{SystemTime, UNIX_EPOCH};

use ankurah::{
    ankql::ast::{Expr, Parsed, Selection},
    core::schema::registration::RegistrationError,
    entity::{Entity, LocalTrxEntity},
    error::{MutationError, RetrievalError},
    model::Mutable,
    property::PropertyError,
    transaction::Transaction,
    Context, EntityId, Model, View,
};
use ankurah_commons::{
    property::Timestamp,
    records::{Closed, ClosedView},
};
use sha2::{Digest, Sha256};

/// The server failed at its own part: its store, in a read, a write or a record that does not
/// read as its model, or the system, which gave no random bytes for a secret. The request may
/// or may not have taken effect, and its asker repeats it. Ankurah's errors are boxed, being
/// large, so that every result that can fail this way stays small.
#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error("stored authority is inconsistent: {0}")]
    Invariant(String),
    #[error("the store could not read records: {0}")]
    Retrieval(Box<RetrievalError>),
    #[error("the store could not write records: {0}")]
    Mutation(Box<MutationError>),
    #[error("a record's property does not read as its model declares: {0}")]
    Property(Box<PropertyError>),
    #[error("a model did not bind to its minted definition: {0}")]
    Registration(Box<RegistrationError>),
    #[error("the system gave no random bytes: {0}")]
    Randomness(getrandom::Error),
}

impl From<RetrievalError> for StoreError {
    fn from(error: RetrievalError) -> Self {
        StoreError::Retrieval(Box::new(error))
    }
}

impl From<MutationError> for StoreError {
    fn from(error: MutationError) -> Self {
        StoreError::Mutation(Box::new(error))
    }
}

impl From<PropertyError> for StoreError {
    fn from(error: PropertyError) -> Self {
        StoreError::Property(Box::new(error))
    }
}

impl From<RegistrationError> for StoreError {
    fn from(error: RegistrationError) -> Self {
        StoreError::Registration(Box::new(error))
    }
}

/// The query `text`, its `?` placeholders filled with `values` in order.
pub(crate) fn query(text: &str, values: impl IntoIterator<Item = Expr<Parsed>>) -> Result<Selection<Parsed>, RetrievalError> {
    let mut selection = ankurah::ankql::parser::parse_selection(text).map_err(RetrievalError::ParseError)?;
    selection.predicate = selection.predicate.populate(values).map_err(RetrievalError::ParseError)?;
    Ok(selection)
}

/// The entity seen through its component `V`, or None when the entity does not carry it.
pub(crate) fn component<V: View>(entity: &Entity) -> Result<Option<V>, RetrievalError> {
    match entity.cast::<V>() {
        Ok(view) => Ok(Some(view)),
        Err(RetrievalError::MissingComponent { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The record `id` seen through its component `V`, or None when the node holds no such
/// entity or the entity does not carry the component.
pub(crate) async fn get<V: View>(context: &Context, id: EntityId) -> Result<Option<V>, RetrievalError> {
    match context.get::<V>(id).await {
        Ok(view) => Ok(Some(view)),
        Err(RetrievalError::EntityNotFound(_) | RetrievalError::MissingComponent { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether a record has ended: it carries the Ankurah Commons' `Closed`, with a time. A record
/// that was reopened carries `Closed` with every field empty, and is open.
pub(crate) fn is_closed(entity: &Entity) -> Result<bool, StoreError> {
    Ok(match component::<ClosedView>(entity)? {
        Some(closed) => closed.closed()?.is_some(),
        None => false,
    })
}

/// Gives `entity`, which `context`'s transaction creates or edits, the component `component`
/// as one more of its components. Ankurah has no typed way yet to create an entity with
/// several components, or to add one to an entity, in one step.
pub(crate) async fn stage<M: Model>(context: &Context, entity: &LocalTrxEntity, component: &M) -> Result<(), StoreError> {
    let model = context.resolve_model_id::<M>().await?;
    component.initialize_new_entity(entity, model, entity.system_epoch())?;
    Ok(())
}

/// Closes the record `id`, which carries the component `M`, in `transaction`: gives its
/// entity the Ankurah Commons' `Closed`, or, on an entity a reopening left with an empty one,
/// fills it.
pub(crate) async fn close<M: Model>(context: &Context, transaction: &Transaction, id: EntityId, closed: &Closed) -> Result<(), StoreError> {
    let record = transaction.get::<M>(&id).await?;
    stage(context, record.entity(), closed).await
}

/// The SHA-256 of `bytes` as 64 lower-case hexadecimal digits: the form the model keeps a digest
/// in, as an API key's secret's and a print's document's.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// This moment, as the Ankurah Commons stores one.
pub(crate) fn now() -> Timestamp {
    // A clock this far from 1970 is broken either way; the moment saturates rather than wraps.
    let millis = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |millis| -millis),
    };
    Timestamp::from_unix_millis(millis)
}
