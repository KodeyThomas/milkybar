//! The attack engine's replay of an attack trace on the compiled protocol (WS18 M10,
//! `declared`): the VM source's re-check of an agreement attack under declared session counts.

use std::cell::RefCell;
use std::collections::BTreeMap;

use milkybar_core::attack::{AttackTrace, TraceReplay, VmReplay};
use milkybar_lang::InterpOptions;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{Executor, Interp};
use milkybar_proto::{Generated, Ty};
use milkybar_vm::Profile;

use crate::{Host, ScriptedNetwork, TraceDraws};

/// Replays a trace's draws and deliveries on the role artifacts, and reads each role's state
/// at its manifest offsets, points in their wire encoding.
pub struct StateReplay<'a> {
    g: &'a Generated,
    artifacts: &'a Artifacts,
    profile: Profile,
    interp: RefCell<Interp>,
}

impl<'a> StateReplay<'a> {
    pub fn new(
        g: &'a Generated,
        artifacts: &'a Artifacts,
        profile: Profile,
    ) -> Result<StateReplay<'a>, String> {
        let options = InterpOptions {
            fuel: u64::MAX / 2,
            mem_bytes: 1 << 32,
            call_depth: 64,
            ..InterpOptions::default()
        };
        let interp = RefCell::new(Interp::new(g, options)?);
        Ok(StateReplay {
            g,
            artifacts,
            profile,
            interp,
        })
    }
}

impl TraceReplay for StateReplay<'_> {
    /// A run that diverges from the trace's wires, or stops at a trap, replays nothing.
    fn replay(&self, trace: &AttackTrace) -> Result<VmReplay, String> {
        let mut host = Host::new(self.g, self.artifacts, self.profile.clone());
        host.sessions = trace.sessions;
        let mut net = ScriptedNetwork::new(self.g, trace)?;
        let run = (host.run(&mut TraceDraws::new(trace), &mut net)).map_err(|u| u.to_string())?;
        if !net.finish().is_empty() {
            return Err("a run that does not replay on the VM".into());
        }
        let mut out = VmReplay::default();
        for s in &run.sessions {
            let roles = self.g.roles.iter().zip(&s.accepted);
            out.accepted
                .push(roles.filter(|r| *r.1).map(|r| r.0.name.clone()).collect());
            let mut states = BTreeMap::new();
            for (role, state) in self.g.roles.iter().zip(&s.states) {
                let Some(state) = state else { continue };
                let mut vars = BTreeMap::new();
                for v in &role.state {
                    let raw = &state[v.offset..v.offset + self.g.backend.state_len(v.ty)];
                    let wire = match v.ty {
                        Ty::Point => (self.interp.borrow_mut())
                            .call("mbp_point_wire", &[raw])
                            .map_err(|e| format!("decoding {}.{}: {e:?}", role.name, v.name))?,
                        _ => raw.to_vec(),
                    };
                    vars.insert(v.name.clone(), wire);
                }
                states.insert(role.name.clone(), vars);
            }
            out.states.push(states);
        }
        Ok(out)
    }
}
