//! Random changes of the directory and random faults of the target, after which
//! healthy cycles have to make both equal.
//!
//! No POST loses its answer after the target did the work, because the emulator
//! then never learns of a resource whose user is gone in the next cycle.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::RunMode;
use super::tests::{CLIENT, TENANT, emulator_with, response};
use crate::control::{ControlBody, ControlError};
use crate::emulator::{Collection, Emulator};
use crate::entropy::Generator;
use crate::form::Form;
use crate::id::Guid;
use crate::provisioning::{ProvisioningRun, Step};
use crate::time::UnixTime;

const NOW: UnixTime = UnixTime::EPOCH;

const PRINCIPAL: &str = "d0000000-0000-4000-8000-000000000001";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

fn object(last: u32) -> String {
    format!("c0000000-0000-4000-8000-{last:012}")
}

/// The app role assignment of the user or group `principal`.
fn assignment(principal: u32) -> Value {
    json!({"id": object(principal + 1000), "principalId": object(principal),
        "resourceId": PRINCIPAL, "appRoleId": "00000000-0000-0000-0000-000000000000"})
}

fn list(answer: Result<ControlBody, ControlError>) -> Vec<Value> {
    let text = answer.expect("the collection exists").into_string();
    let list: Value = serde_json::from_str(&text).expect("the list is JSON");
    list["value"].as_array().expect("a list").clone()
}

/// The object ID that a resource has as its `externalId`.
fn owner(resource: &Value) -> String {
    resource["externalId"].as_str().expect("an ID").to_owned()
}

struct Simulation {
    emulator: Emulator,
    generator: Generator,
    /// The resources of the target by their ID, which starts with the kind and
    /// is part of no other.
    resources: BTreeMap<String, Value>,
    created: u32,
    users: u32,
    groups: [u32; 2],
    /// The users who are deleted softly.
    deleted: BTreeSet<String>,
    /// The users who were out of scope in a cycle, whose resource can outlive
    /// them.
    released: BTreeSet<String>,
    /// The ID that the target accepts in no PATCH of members.
    refused: Option<String>,
}

impl Simulation {
    fn new(seed: u32) -> Self {
        let tenant = json!({"id": TENANT,
            "groups": [{"id": object(5001), "displayName": "A"},
                {"id": object(5002), "displayName": "B"}],
            "applications": [{"appId": CLIENT, "displayName": "Orders"}],
            "servicePrincipals": [{"appId": CLIENT, "id": PRINCIPAL}],
            "appRoleAssignments": [assignment(5001), assignment(5002)]});
        let flag = ["", "?aadOptscim062020"][usize::from(seed % 4 > 1)];
        let manager = format!("{ENTERPRISE}:manager");
        let job = json!({"tenantUrl": format!("https://app.example{flag}"),
            "secretToken": "hunter2", "membersPerPatch": seed % 2 + 1, "mappings": {"users": [
                {"path": "active", "source": "accountEnabled"},
                {"path": "userName", "source": "userPrincipalName"},
                {"path": "externalId", "source": "objectId"},
                {"path": manager, "source": "manager"}]}});
        Self {
            emulator: emulator_with(&tenant, &job),
            generator: Generator::from_seed(u64::from(seed)),
            resources: BTreeMap::new(),
            created: 0,
            users: 0,
            groups: [5001, 5002],
            deleted: BTreeSet::new(),
            released: BTreeSet::new(),
            refused: None,
        }
    }

    /// A number below `end`.
    fn pick(&mut self, end: u32) -> u32 {
        self.generator.number(&(0..=end - 1))
    }

    /// Makes one change, which the directory can also refuse. A restored user
    /// gets a new name, because another resource can keep the old one taken. One
    /// kind of change gives the name of a user who leaves the scope, or left it
    /// before, to a new one. Another deletes a group softly, or restores it.
    fn change(&mut self) {
        let (kind, name, slot) = (self.pick(28), self.pick(3), self.pick(2));
        let fresh = self.generator.guid();
        let (last, back, other) = (self.users, self.pick(4), self.pick(4));
        let user = last.saturating_sub(back).max(1);
        let other = last.saturating_sub(other).max(1);
        let slot = usize::from(slot == 1);
        let (id, group) = (object(user), object(self.groups[slot]));
        let emulator = &self.emulator;
        let create = |collection, body: Value| {
            let body = body.to_string();
            emulator
                .create(TENANT, collection, body.as_bytes(), NOW)
                .is_ok()
        };
        let change = |collection, id: &str, body: Value| {
            let body = body.to_string();
            let updated = emulator.update(TENANT, collection, id, body.as_bytes(), NOW);
            updated.is_ok()
        };
        let update = |body| change(Collection::Users, &id, body);
        let delete = |collection, id: &str| emulator.delete(TENANT, collection, id, NOW).is_ok();
        let new_name = json!({"userPrincipalName": format!("{fresh}@alpha.test")});
        let member = json!({"id": id}).to_string();
        let is_done = match kind {
            0..=2 => {
                self.users += 1;
                let name = format!("n{name}@alpha.test");
                let user = json!({"id": object(last + 1), "userPrincipalName": name});
                create(Collection::Users, user)
                    && create(Collection::AppRoleAssignments, assignment(last + 1))
            }
            3 => update(new_name),
            4 | 5 => update(json!({"manager": object(other)})),
            6 => update(json!({"manager": null})),
            7 => delete(Collection::Users, &id) && self.deleted.insert(id),
            8 => {
                let is_restored = emulator.restore(TENANT, &id, b"", NOW).is_ok();
                is_restored && update(new_name) && self.deleted.remove(&id)
            }
            9 => emulator.purge(TENANT, &id, NOW).is_ok() && self.deleted.remove(&id),
            10 => create(Collection::AppRoleAssignments, assignment(user)),
            11 => delete(Collection::AppRoleAssignments, &object(user + 1000)),
            12 => {
                let old = emulator.get(TENANT, Collection::Users, &id);
                let old = old.map(|user| serde_json::from_str::<Value>(&user.into_string()));
                let mut successor = json!({"id": object(last + 1)});
                if let Ok(Ok(old)) = old {
                    successor["userPrincipalName"] = old["userPrincipalName"].clone();
                }
                let _ = delete(Collection::AppRoleAssignments, &object(user + 1000));
                update(new_name) && create(Collection::Users, successor) && {
                    self.users += 1;
                    create(Collection::AppRoleAssignments, assignment(last + 1))
                }
            }
            13..=16 => emulator
                .add_member(TENANT, &group, member.as_bytes(), NOW)
                .is_ok(),
            17..=21 => emulator.delete_member(TENANT, &group, &id, NOW).is_ok(),
            22 | 23 => update(json!({"accountEnabled": other % 2 == 0})),
            24 => {
                let name = json!({"displayName": fresh.to_string()});
                change(Collection::Groups, &group, name)
            }
            26 | 27 => {
                let group = Guid::parse(&group).expect("an ID");
                let toggled = emulator.with_directory(TENANT, NOW, |directory| {
                    match directory.deleted_type(group) {
                        Some(_) => directory.restore(group, None),
                        None => directory.delete(group),
                    }
                });
                toggled.is_ok()
            }
            _ => {
                self.groups[slot] += 2;
                let new = self.groups[slot];
                let name = ["A", "B"][slot];
                let group_object = json!({"id": object(new), "displayName": name});
                delete(Collection::Groups, &group)
                    && create(Collection::Groups, group_object)
                    && create(Collection::AppRoleAssignments, assignment(new))
            }
        };
        assert!(is_done || kind < 25, "the change of a group is possible");
    }

    /// The answer of a healthy target.
    fn answer(&mut self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let (kind, id) = path.split_once('/').unwrap_or((path, ""));
        if let Some(filter) = Form::parse(query.as_bytes()).get("filter") {
            let (name, value) = filter.split_once(" eq ").expect("an equality");
            let value: Value = serde_json::from_str(value).expect("a JSON string");
            let all = self.resources.iter().filter(|(id, _)| id.starts_with(kind));
            let found = all.map(|(_, resource)| resource);
            let found: Vec<_> = found.filter(|one| one[name] == value).collect();
            let schema = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
            let list = json!({"schemas": [schema], "totalResults": found.len(),
                "Resources": found});
            return (200, list);
        }
        if method == "POST" {
            self.created += 1;
            let id = format!("{kind}{}.", self.created);
            let mut resource = body.clone();
            resource["id"] = json!(id);
            resource["members"] = json!([]);
            self.resources.insert(id, resource.clone());
            return (201, resource);
        }
        if method == "DELETE" {
            let is_gone = self.resources.remove(id).is_none();
            return (if is_gone { 404 } else { 204 }, json!({}));
        }
        let Some(resource) = self.resources.get_mut(id) else {
            return (404, json!({}));
        };
        for operation in body["Operations"].as_array().into_iter().flatten() {
            let value = &operation["value"];
            match operation["path"].as_str() {
                Some(path) if path.starts_with("members") => {
                    let members = resource["members"].as_array_mut().expect("a list");
                    let changed = value.as_array().into_iter().flatten();
                    let mut changed: Vec<_> = changed.map(|one| one["value"].clone()).collect();
                    changed.extend(path.split('"').nth(1).map(Value::from));
                    members.retain(|member| !changed.contains(member));
                    if operation["op"]
                        .as_str()
                        .is_some_and(|op| op.eq_ignore_ascii_case("add"))
                    {
                        members.extend(changed);
                    }
                }
                Some(path) if path.ends_with(":manager") => {
                    resource[ENTERPRISE]["manager"] = json!({"value": value});
                }
                Some("active") => resource["active"] = json!(value == "True" || value == true),
                Some(path) => resource[path] = value.clone(),
                None => {
                    for (name, value) in value.as_object().expect("several attributes") {
                        resource[name] = value.clone();
                    }
                }
            }
        }
        (200, resource.clone())
    }

    /// Runs a cycle in which one of `one_in` requests goes wrong, or none if it
    /// is 0. Returns the numbers of reads and of other requests.
    fn cycle(&mut self, one_in: u32) -> (usize, usize) {
        let run = self
            .emulator
            .start_provisioning(TENANT, CLIENT, RunMode::Cycle, b"");
        self.run(run.expect("the job is idle"), None, one_in)
    }

    /// Provisions one of the last users on demand, with faults as in
    /// [`Self::cycle`].
    fn provision_someone(&mut self, one_in: u32) {
        let user = object(self.users.saturating_sub(self.pick(4)).max(1));
        self.provision_on_demand(&user, one_in);
    }

    /// Creates the resource of a manager again while a direct report is out of
    /// scope, and no cycle sees any of it.
    fn replace_a_manager_on_demand(&mut self) {
        let (users, ..) = self.directory();
        let mut pairs = users.iter().filter_map(|user| {
            let (user, manager) = (user["id"].as_str()?, user["manager"].as_str()?);
            let number = user.rsplit('-').next()?.parse::<u32>().ok()?;
            Some((number, manager.to_owned()))
        });
        let Some((user, manager)) = pairs.next_back() else {
            return;
        };
        let assigned = object(user + 1000);
        let assignments = Collection::AppRoleAssignments;
        if self
            .emulator
            .delete(TENANT, assignments, &assigned, NOW)
            .is_ok()
        {
            self.resources.retain(|_, one| owner(one) != manager);
            self.provision_on_demand(&manager, 0);
            let body = assignment(user).to_string();
            let created = self
                .emulator
                .create(TENANT, assignments, body.as_bytes(), NOW);
            created.expect("the assignment is new");
        }
    }

    /// Provisions a user on demand. One who is gone cannot be named.
    fn provision_on_demand(&mut self, user: &str, one_in: u32) {
        let body = json!({"userId": user}).to_string();
        let run =
            self.emulator
                .start_provisioning(TENANT, CLIENT, RunMode::OnDemand, body.as_bytes());
        if let Ok(run) = run {
            self.run(run, Some(user), one_in);
        }
    }

    /// Carries out `run`, which processes only the user `named` if there is one.
    fn run(
        &mut self,
        mut run: ProvisioningRun,
        named: Option<&str>,
        one_in: u32,
    ) -> (usize, usize) {
        let (users, scope, _) = self.directory();
        let outside = users.iter().map(|user| user["id"].as_str().expect("an ID"));
        let outside = outside.filter(|id| !scope.contains(*id));
        let outside = outside.filter(|id| named.is_none_or(|named| named == *id));
        self.released.extend(outside.map(str::to_owned));
        let (mut reads, mut writes) = (0, 0);
        while let Step::Send(request) = run.next_step() {
            let stored = self.emulator.store_provisioning(&mut run);
            stored.expect("the job exists");
            let method = request.method();
            if method == "GET" {
                reads += 1;
            } else {
                writes += 1;
            }
            let is_faulty = one_in > 0 && self.pick(one_in) == 0;
            let fault = if is_faulty { self.pick(7) + 1 } else { 0 };
            let path = request.target().replacen('/', "", 1);
            let text = request.body().unwrap_or("null");
            let body = serde_json::from_str(text).expect("the body is JSON");
            if fault == 1 && method != "POST" && !path.contains("filter=") {
                let (_, id) = path.split_once('/').expect("an ID");
                let id = id.split('?').next().expect("a path");
                self.resources.remove(id);
            }
            let is_lost = [2, 3].contains(&fault) && method != "POST";
            let is_refused = path.starts_with("Groups/")
                && self
                    .refused
                    .as_ref()
                    .is_some_and(|id| text.contains(id.as_str()));
            let (mut status, mut answer) = (500, json!({}));
            if !is_refused && (fault < 2 || is_lost) {
                (status, answer) = self.answer(method, &path, &body);
            }
            match fault {
                _ if is_refused => status = 400,
                0 | 1 => {}
                3 | 4 => return (reads, writes),
                5 => status = 401,
                7 => status = 400,
                _ => status = 500,
            }
            let consumed = run.consume(response(status, &answer));
            consumed.expect("the request is outstanding");
        }
        let report = self.emulator.finish_provisioning(run);
        report.expect("the job exists");
        (reads, writes)
    }

    /// The users, the IDs of all principals in scope, and the members of each
    /// group that is not deleted.
    fn directory(
        &self,
    ) -> (
        Vec<Value>,
        BTreeSet<String>,
        BTreeMap<String, BTreeSet<String>>,
    ) {
        let id_of = |object: &Value| object["id"].as_str().expect("an ID").to_owned();
        let assigned = list(self.emulator.list(TENANT, Collection::AppRoleAssignments));
        let assigned = assigned
            .iter()
            .filter_map(|one| one["principalId"].as_str());
        let mut scope: BTreeSet<_> = assigned.map(str::to_owned).collect();
        let mut groups = BTreeMap::new();
        for group in self.groups.map(object) {
            let Ok(members) = self.emulator.members(TENANT, &group) else {
                continue;
            };
            let members = list(Ok(members));
            let members: BTreeSet<_> = members.iter().map(id_of).collect();
            scope.extend(members.iter().cloned());
            groups.insert(group, members);
        }
        let users = list(self.emulator.list(TENANT, Collection::Users));
        (users, scope, groups)
    }

    /// Compares the target with the directory, except for the refused member.
    /// Returns the number of users whose manager has no resource, whom each
    /// cycle reads again.
    fn check(&self, context: &str) -> usize {
        let (users, scope, groups) = self.directory();
        let mut resources = BTreeMap::new();
        for resource in self.resources.values() {
            let old = resources.insert(owner(resource), resource);
            assert!(old.is_none(), "{context}: two resources of one object");
        }
        let exists = |id: &String| {
            groups.contains_key(id)
                || self.deleted.contains(id)
                || users.iter().any(|user| user["id"] == *id)
        };
        for (id, resource) in &resources {
            assert!(
                exists(id) || self.released.contains(id),
                "{context}: {id} is left"
            );
            let is_in_scope = scope.contains(id) && !self.deleted.contains(id);
            assert!(
                is_in_scope || resource["active"] == false,
                "{context}: {id} is active"
            );
        }
        let id_of = |object: &Value| Some(&resources.get(object.as_str()?)?["id"]);
        let mut deferred = 0;
        for user in users
            .iter()
            .filter(|user| scope.contains(user["id"].as_str().expect("an ID")))
        {
            let resource = resources.get(user["id"].as_str().expect("an ID"));
            let resource = resource.unwrap_or_else(|| panic!("{context}: {user} is missing"));
            assert_eq!(resource["userName"], user["userPrincipalName"], "{context}");
            assert_eq!(
                resource["active"], user["accountEnabled"],
                "{context}: {user}"
            );
            let shown = &resource[ENTERPRISE]["manager"]["value"];
            match id_of(&user["manager"]) {
                Some(manager) => assert_eq!(shown, manager, "{context}: manager of {user}"),
                None if user["manager"].is_null() => {
                    assert!(
                        shown.is_null() || shown == "",
                        "{context}: manager of {user}"
                    );
                }
                None => {
                    let is_another = shown
                        .as_str()
                        .is_some_and(|id| self.resources.contains_key(id));
                    assert!(!is_another, "{context}: {user} shows another manager");
                    deferred += 1;
                }
            }
        }
        for (group, members) in &groups {
            let resource = resources.get(group);
            let resource = resource.unwrap_or_else(|| panic!("{context}: {group} is missing"));
            let text = self.emulator.get(TENANT, Collection::Groups, group);
            let text = text.expect("the group exists").into_string();
            let group: Value = serde_json::from_str(&text).expect("the group is JSON");
            assert_eq!(resource["displayName"], group["displayName"], "{context}");
            let is_refused = |id: &&Value| self.refused.as_deref() == id.as_str();
            let shown = resource["members"].as_array().into_iter().flatten();
            let shown: BTreeSet<_> = shown
                .filter(|id| {
                    let resource = self.resources.get(id.as_str().expect("an ID"));
                    resource.is_some_and(|one| !self.deleted.contains(&owner(one)))
                })
                .filter(|id| !is_refused(id))
                .filter_map(Value::as_str)
                .collect();
            let wanted = members
                .iter()
                .filter_map(|id| Some(&resources.get(id)?["id"]));
            let wanted: BTreeSet<_> = wanted
                .filter(|id| !is_refused(id))
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(shown, wanted, "{context}: members of {group}");
        }
        deferred
    }

    /// Checks after one healthy cycle that no user in scope shows a manager whose
    /// resource belongs to somebody else.
    fn check_managers(&self, context: &str) {
        let (users, scope, _) = self.directory();
        for resource in self.resources.values() {
            let id = owner(resource);
            let user = users.iter().find(|user| user["id"] == id);
            let shown = &resource[ENTERPRISE]["manager"]["value"];
            let shown = shown.as_str().and_then(|id| self.resources.get(id));
            if let (Some(user), Some(shown)) = (user, shown)
                && scope.contains(&id)
                && resource["active"] == user["accountEnabled"]
            {
                assert_eq!(user["manager"], owner(shown), "{context}: manager of {id}");
            }
        }
    }

    /// Lets the target refuse one user as a member, in cycles that work
    /// otherwise. All other members have to arrive in spite of that.
    fn refuse_a_member(&mut self, context: &str) {
        let users = self.resources.keys().filter(|id| id.starts_with("Users"));
        let mut users: Vec<_> = users.cloned().collect();
        let count = u32::try_from(users.len()).expect("few users");
        if count > 0 {
            let index = usize::try_from(self.pick(count)).expect("a small number");
            self.refused = Some(users.swap_remove(index));
        }
        for changes in [0, 4, 4] {
            for _ in 0..changes {
                self.change();
            }
            self.cycle(0);
        }
        self.cycle(0);
        self.check(context);
        self.refused = None;
    }
}

#[test]
fn healthy_cycles_make_the_target_equal_after_random_changes_and_faults() {
    for seed in 0..160 {
        let mut simulation = Simulation::new(seed);
        for round in 0..20 {
            for _ in 0..simulation.pick(5) {
                simulation.change();
            }
            let is_healthy = simulation.pick(3) == 0;
            let one_in = if is_healthy {
                0
            } else {
                simulation.pick(9) + 2
            };
            if simulation.pick(3) == 0 {
                simulation.provision_someone(one_in);
                for _ in 0..simulation.pick(3) {
                    simulation.change();
                }
            }
            if simulation.pick(6) == 0 {
                simulation.replace_a_manager_on_demand();
            }
            simulation.cycle(one_in);
            let context = format!("seed {seed}, round {round}");
            if is_healthy {
                simulation.check_managers(&context);
            }
            if seed % 2 == 0 && simulation.pick(6) == 0 {
                simulation.refuse_a_member(&context);
            }
            if simulation.pick(3) == 0 {
                simulation.cycle(0);
                simulation.cycle(0);
                let deferred = simulation.check(&context);
                let (reads, writes) = simulation.cycle(0);
                assert!(
                    reads <= 1 + deferred && writes == 0,
                    "{context}: {reads}, {writes}"
                );
            }
        }
    }
}
