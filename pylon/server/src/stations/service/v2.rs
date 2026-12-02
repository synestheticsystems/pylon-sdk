use super::*;
use crate::{
    reach::ScopeGraph,
    registry::scopes,
    stations::{ask_v2, authority_events},
};
use ankurah::EntityId;
use ankurah_commons::property::Ulid;
use koinon_commons::public_key::PublicKey;
use koinon_pylon_model::registry::ScopeMember;
use koinon_pylon_protocol::{
    read_frame_bytes, request_id, write_frame_bytes, InEnvelope, Registered, RegistrationScope, RegistryHello, RequestFromRegistry,
    RequestToRegistry, MAX_REQUEST_TO_REGISTRY_LEN,
};

fn denied(code: RefusalCode, message: impl Into<String>) -> Refusal {
    Refusal { code, message: message.into() }
}
fn internal(error: impl std::fmt::Display) -> Refusal {
    error!(%error,"registry request failed");
    denied(RefusalCode::InternalFailure, "The registry could not complete this request.")
}
fn summary(registration: crate::registry::registrations::Registration) -> Registered {
    Registered {
        application: registration.application.expect("v2 registration has an application"),
        grant: registration.grant.expect("v2 registration has a grant"),
        registered_ms: registration.registered_ms,
    }
}
fn encoded<A: InEnvelope>(answer: Result<A, Refusal>, id: Ulid) -> Result<Vec<u8>, koinon_pylon_protocol::EnvelopeRefused> {
    match answer {
        Ok(answer) => Reply::Answer(answer),
        Err(refusal) => Reply::Refusal(refusal),
    }
    .envelope_with_id(id)
}

impl<SE: StorageEngine + Send + Sync + 'static> Shared<SE> {
    pub(super) async fn answer_v2(&self, station: &StationConnection, mut send: SendStream, mut recv: RecvStream) {
        let Ok(Ok(bytes)) = tokio::time::timeout(self.waits.request, read_frame_bytes(&mut recv, MAX_REQUEST_TO_REGISTRY_LEN)).await else {
            return;
        };
        let Ok(id) = request_id(&bytes) else {
            return;
        };
        let request = match RequestToRegistry::read(&bytes) {
            Ok(request) => request,
            Err(error) => {
                if let Ok(reply) = Reply::<Acknowledged>::from_envelope_refusal(error).envelope_with_id(id) {
                    let _ = write_frame_bytes(&mut send, &reply, MAX_REPLY_LEN).await;
                    let _ = send.finish();
                }
                return;
            }
        };
        let answer = match request {
            RequestToRegistry::Hello => {
                let answer = registrations::open_for(&self.context, &station.key, self.registry.principal)
                    .await
                    .map(|registration| RegistryHello {
                        registry_name: self.server_name.clone(),
                        registered: registration.map(summary).into_iter().collect(),
                    })
                    .map_err(internal);
                encoded(answer, id)
            }
            RequestToRegistry::SignIn { id_token, nonce_seed } => {
                let answer = async {
                    let signed_in = self.sign_in(station, &id_token, &nonce_seed).await?;
                    let mut events = self.node.storage.dump_entity_events(self.registry.principal).await.map_err(internal)?;
                    events.sort_by_key(|event| event.payload.generation());
                    match ask_v2::<Acknowledged>(&station.connection, &RequestFromRegistry::PushEvents { events }, None)
                        .await
                        .map_err(internal)?
                    {
                        Reply::Answer(_) => Ok(signed_in),
                        _ => Err(denied(RefusalCode::NotAuthorized, "The station did not accept this registry's identity events.")),
                    }
                }
                .await;
                encoded(answer, id)
            }
            RequestToRegistry::PushEvents { events } => {
                let answer = async {
                    if !self.has_signed_in(station).await.map_err(internal)? {
                        return Err(denied(RefusalCode::NotSignedIn, "Sign in before sending records."));
                    }
                    let _importing = self.importing.lock().await;
                    let received = events;
                    let events = self.unseen_events(&received).await.map_err(internal)?;
                    crate::stations::legacy_values::check(&events).map_err(|error| denied(RefusalCode::BadRequest, error.to_string()))?;
                    let key = PublicKey::from_text(&station.key).map_err(internal)?;
                    authority_events::check(&self.context, &events, key, self.registry.principal)
                        .await
                        .map_err(|error| denied(RefusalCode::NotAuthorized, error.to_string()))?;
                    self.node.import_events(&events).await.map_err(|error| denied(RefusalCode::BadRequest, error.to_string()))?;
                    self.refresh_legacy(&received).await.map_err(internal)?;
                    Ok(Acknowledged {})
                }
                .await;
                encoded(answer, id)
            }
            RequestToRegistry::Register { station: record, scope, application } => {
                encoded(self.register_v2(station, &record, scope, application).await, id)
            }
            RequestToRegistry::GetCatalog => encoded(Ok(self.catalog.clone()), id),
        };
        match answer {
            Ok(answer) => {
                if let Err(error) = write_frame_bytes(&mut send, &answer, MAX_REPLY_LEN).await {
                    debug!(%error,"registry reply failed");
                }
                let _ = send.finish();
            }
            Err(error) => error!(%error,"registry reply could not be encoded"),
        }
    }

    async fn register_v2(
        &self,
        station: &StationConnection,
        record: &str,
        scope: RegistrationScope,
        application: EntityId,
    ) -> Result<Registered, Refusal> {
        let signed_in = station.signed_in().ok_or_else(|| denied(RefusalCode::NotSignedIn, "Sign in before registering this station."))?;
        if application != self.registry.principal {
            return Err(denied(RefusalCode::NotAuthorized, "This registry does not host that application."));
        }
        let record = EntityId::from_base64(record).map_err(|error| denied(RefusalCode::BadRequest, error.to_string()))?;
        let _registering = self.registering.lock().await;
        if let Some(open) = registrations::open_for(&self.context, &station.key, application).await.map_err(internal)? {
            if open.station != record || open.registered_by != signed_in.principal {
                return Err(denied(RefusalCode::NotAuthorized, "This station already has a different registration."));
            }
            let repeats = match &scope {
                RegistrationScope::Listed { id, sub_scope } => {
                    EntityId::from_base64(sub_scope.as_deref().unwrap_or(id)).ok() == Some(open.placement.scope.id())
                }
                RegistrationScope::First { name } => scopes::scope(&self.context, open.placement.scope.id())
                    .await
                    .map_err(internal)?
                    .is_some_and(|scope| scope.name == name.as_str()),
            };
            if !repeats {
                return Err(denied(RefusalCode::NotAuthorized, "This station is already registered in another scope."));
            }
            return Ok(summary(open));
        }
        let member = match scope {
            RegistrationScope::Listed { id, sub_scope } => {
                let id = EntityId::from_base64(sub_scope.as_deref().unwrap_or(&id))
                    .map_err(|error| denied(RefusalCode::BadRequest, error.to_string()))?;
                let member = ScopeMember { scope: id.into() };
                let graph = ScopeGraph::load(&self.context).await.map_err(internal)?;
                let memberships = scopes::memberships(&self.context, signed_in.principal).await.map_err(internal)?;
                if !memberships.iter().any(|holder| graph.reaches(holder, &member)) {
                    return Err(denied(RefusalCode::NotAuthorized, "You are not a member of this scope."));
                }
                member
            }
            RegistrationScope::First { name } => {
                return registrations::register_first_for(&self.context, &station.key, record, application, &name, signed_in.principal)
                    .await
                    .map(summary)
                    .map_err(internal)
            }
        };
        registrations::register_for(&self.context, &station.key, record, application, member, signed_in.principal)
            .await
            .map(summary)
            .map_err(internal)
    }
}
