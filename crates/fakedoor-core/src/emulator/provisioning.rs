//! The operations of the control API on provisioning jobs and their runs.

use super::Emulator;
use super::objects::client_id;
use crate::control::{ControlBody, ControlError, parse, parse_nothing, parse_optional};
use crate::provisioning::{JobSpec, ProvisioningRun, RestartSpec};
use crate::tenant::{OnDemandSpec, RunRequest};

/// A kind of run that the control API can start.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunMode {
    /// Looks up random values, which tests the address and the token.
    TestConnection,
    /// Provisions what has changed since the last cycle, or everything in the
    /// first one.
    Cycle,
    /// Provisions the one user or group that the body names.
    OnDemand,
}

impl Emulator {
    /// Creates or replaces the provisioning job of an application and returns
    /// it without its token.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the application does not exist, for
    /// settings that are invalid or not emulated, and while a run of the job is
    /// in progress.
    pub fn put_provisioning(
        &self,
        tenant: &str,
        application: &str,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        let spec: JobSpec = parse(json)?;
        self.with_tenant(tenant, |tenant| {
            tenant.put_job(client_id(application)?, spec)
        })
    }

    /// Returns the provisioning job of an application without its token.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job does not exist.
    pub fn provisioning(
        &self,
        tenant: &str,
        application: &str,
    ) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            Ok(tenant.job(client_id(application)?)?.view())
        })
    }

    /// Deletes a provisioning job with its links and its reports.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job does not exist, and while a run
    /// of the job is in progress.
    pub fn delete_provisioning(&self, tenant: &str, application: &str) -> Result<(), ControlError> {
        self.with_tenant(tenant, |tenant| tenant.delete_job(client_id(application)?))
    }

    /// Makes the next cycle an initial one, and with `{"resetLinks": true}`
    /// also forgets which resources belong to which objects. `json` can be
    /// empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job does not exist, for an invalid
    /// body, and while a run of the job is in progress.
    pub fn restart_provisioning(
        &self,
        tenant: &str,
        application: &str,
        json: &[u8],
    ) -> Result<ControlBody, ControlError> {
        let spec: RestartSpec = parse_optional(json)?;
        self.with_tenant(tenant, |tenant| {
            tenant.restart_job(client_id(application)?, &spec)
        })
    }

    /// Returns the report of an earlier run. A job keeps at most the last 20, and
    /// fewer if they are large together. A new token drops all of them.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant, the job, or the report does not exist.
    pub fn provisioning_report(
        &self,
        tenant: &str,
        application: &str,
        run: &str,
    ) -> Result<ControlBody, ControlError> {
        self.with_tenant(tenant, |tenant| {
            tenant.job(client_id(application)?)?.report(run)
        })
    }

    /// Starts a run over the directory as it is now. The caller then sends the
    /// requests that the run plans, and passes the run to
    /// [`store_provisioning`](Self::store_provisioning) before each of them and
    /// to [`finish_provisioning`](Self::finish_provisioning) at the end.
    ///
    /// `json` names the object of an on-demand run, and is empty or an object
    /// without fields for the other modes.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job does not exist, for an invalid
    /// body, for a deleted or a restored user in an on-demand run, and while
    /// another run of the job is in progress.
    pub fn start_provisioning(
        &self,
        tenant: &str,
        application: &str,
        mode: RunMode,
        json: &[u8],
    ) -> Result<ProvisioningRun, ControlError> {
        let request = if mode == RunMode::OnDemand {
            RunRequest::OnDemand(parse::<OnDemandSpec>(json)?)
        } else {
            parse_nothing(json)?;
            if mode == RunMode::Cycle {
                RunRequest::Cycle
            } else {
                RunRequest::TestConnection
            }
        };
        self.with_tenant(tenant, |tenant| {
            tenant.start_run(client_id(application)?, &request)
        })
    }

    /// Stores what `run` has learned so far, so that it survives if the run is
    /// dropped. An error means that the next request must not be sent.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job was deleted since the start, and
    /// if the application or its service principal is deleted. In the second case
    /// the job keeps the findings and a report, and the run is over.
    pub fn store_provisioning(&self, run: &mut ProvisioningRun) -> Result<(), ControlError> {
        self.with_tenant(&run.tenant().to_string(), |tenant| {
            tenant.store_findings(run)
        })
    }

    /// Ends `run`, stores its report, and returns the report.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant or the job was deleted since the start, and
    /// if the application or its service principal is deleted. In the second case
    /// the job keeps the report.
    pub fn finish_provisioning(&self, run: ProvisioningRun) -> Result<ControlBody, ControlError> {
        let report = run.report();
        let stored = report.clone();
        self.with_tenant(&run.tenant().to_string(), |tenant| {
            tenant.finish_run(run, stored)
        })?;
        Ok(report)
    }
}

#[cfg(test)]
mod simulation;

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::RunMode;
    use crate::base_url::BaseUrl;
    use crate::emulator::{Emulator, Limits};
    use crate::entropy::Entropy;
    use crate::provisioning::{NoRequestOutstanding, ProvisioningRun, Step, TargetOutcome};
    use crate::time::UnixTime;

    pub(super) const TENANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    pub(super) const CLIENT: &str = "11111111-2222-3333-4444-555555555555";

    pub(super) fn emulator_with(tenant: &Value, job: &Value) -> Emulator {
        let entropy = Entropy::from([7; 32]);
        let emulator = Emulator::new(BaseUrl::localhost(8443), Limits::default(), &entropy);
        emulator
            .create_tenant(tenant.to_string().as_bytes(), &entropy, UnixTime::EPOCH)
            .expect("the tenant is valid");
        emulator
            .put_provisioning(TENANT, CLIENT, job.to_string().as_bytes())
            .expect("the job is valid");
        emulator
    }

    fn emulator(users: &[Value]) -> Emulator {
        let tenant = json!({"id": TENANT, "users": users,
            "applications": [{"appId": CLIENT, "displayName": "Orders"}]});
        let job =
            json!({"tenantUrl": "https://app.example", "secretToken": "hunter2", "scope": "all"});
        emulator_with(&tenant, &job)
    }

    fn started(emulator: &Emulator) -> ProvisioningRun {
        emulator
            .start_provisioning(TENANT, CLIENT, RunMode::Cycle, b"")
            .expect("the job is idle")
    }

    fn nothing() -> TargetOutcome {
        let schema = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
        response(200, &json!({"schemas": [schema], "totalResults": 0}))
    }

    /// Plays a target without resources that creates every object, and returns
    /// the report.
    fn create_everything(run: &mut ProvisioningRun) -> Value {
        let mut created = 0;
        while let Step::Send(request) = run.next_step() {
            let outcome = if request.method() == "GET" {
                nothing()
            } else {
                created += 1;
                response(201, &json!({"id": created.to_string()}))
            };
            run.consume(outcome).expect("the request is outstanding");
        }
        serde_json::from_str(&run.report().into_string()).expect("the report is JSON")
    }

    pub(super) fn response(status: u16, body: &Value) -> TargetOutcome {
        TargetOutcome::Response {
            status,
            retry_after: None,
            body: body.to_string().into_bytes(),
        }
    }

    #[test]
    fn run_repeats_its_request_until_one_outcome_arrives_and_hides_the_token() {
        let emulator = emulator(&[json!({"userPrincipalName": "ada@alpha.test"})]);
        let mut run = started(&emulator);
        assert_eq!(run.consume(nothing()), Err(NoRequestOutstanding));
        let (Step::Send(first), Step::Send(again)) = (run.next_step(), run.next_step()) else {
            panic!("a cycle starts with a probe");
        };
        assert_eq!(first.target(), again.target());
        assert!(first.headers().any(|(_, value)| value == "Bearer hunter2"));
        assert!(!format!("{run:?} {first:?}").contains("hunter2"));
        run.consume(nothing()).expect("the probe is outstanding");
        assert_eq!(run.consume(nothing()), Err(NoRequestOutstanding));
    }

    #[test]
    fn exchanges_beyond_the_limit_are_left_out_of_the_report() {
        let users: Vec<_> = (0..5001)
            .map(|user| json!({"userPrincipalName": format!("user{user}@alpha.test")}))
            .collect();
        let report = create_everything(&mut started(&emulator(&users)));
        assert_eq!(report["exchangesTruncated"], true);
        assert_eq!(report["exchanges"].as_array().map(Vec::len), Some(10_000));
        assert_eq!(report["counts"]["created"], 5001);
    }

    #[test]
    fn report_leaves_out_the_bodies_of_large_values() {
        let name = "x".repeat(6 * 1024 * 1024);
        let users: Vec<_> = (0..3)
            .map(|user| json!({"userPrincipalName": format!("u{user}@alpha.test"), "displayName": name}))
            .collect();
        let report = create_everything(&mut started(&emulator(&users)));
        let exchanges = report["exchanges"].as_array().expect("a list");
        let posts = exchanges.iter().filter(|one| one["method"] == "POST");
        let bodies: Vec<_> = posts.map(|one| !one["requestBody"].is_null()).collect();
        assert_eq!(bodies, [true, true, false]);
        assert_eq!(report["requestBodiesTruncated"], true);
    }
}
