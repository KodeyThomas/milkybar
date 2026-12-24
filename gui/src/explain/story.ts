import type { Trace } from '../trace/format.ts';
import { actionWords, busySession, capital, changed, goalKind, groupOf, lineOf, marked, nameOf, receiverRole, rejecters, senderRole, sentName, untouched, type Play, type Stop } from '../state/model.ts';

export interface Part { title?: string; text: string[] }
export interface Story { head: string; parts: Part[] }

const list = (all: string[]) => all.length < 2 ? all.join('') : `${all.slice(0, -1).join(', ')} and ${all.at(-1)}`;

/** What the run is doing at a stop, in a few words. */
export function doing(t: Trace, play: Play, stop: Stop): string {
  switch (stop.kind) {
    case 'start': return 'Nothing has run yet';
    case 'arrive': return t.messages[stop.message]!.alter ? `${t.roles[receiverRole(t, stop.message)]} receives ${marked(sentName(t, stop.message))}` : `${t.roles[receiverRole(t, stop.message)]} has ${marked(sentName(t, stop.message))}`;
    case 'lost': return `${marked(sentName(t, stop.message))} never arrives`;
    case 'check': { const { role, span } = t.checks[stop.check]!; return `${role === null ? 'The final check is' : `${t.roles[role]} checks`} ${lineOf(span)}`; }
    case 'compute': return `${t.roles[stop.role]} computes ${list(stop.bindings.map(b => marked(nameOf(t, b))))}`;
    case 'verify': return `The final check ${play.session.verify?.result === 'passed' ? 'passes' : 'fails'}`;
  }
}

export function stepStory(t: Trace, play: Play, stop: Stop): Story {
  const head = doing(t, play, stop), say = (...text: string[]): Story => ({ head, parts: [{ text }] });
  switch (stop.kind) {
    case 'start': return say('Step forward to bring in the first message, or play the whole run.', 'Flip a switch on a wire at any time to change what the attacker does.');
    case 'arrive': case 'lost': {
      const { action, sent } = play.session.transfers[stop.message]!, name = marked(sentName(t, stop.message)), from = t.roles[senderRole(t, stop.message)], to = t.roles[receiverRole(t, stop.message)];
      if (!t.messages[stop.message]!.alter) return say(`${to} knows ${name} before the protocol starts, and the attacker cannot change it.`);
      if (stop.kind === 'lost') return say(`${from} sent ${name}. The attacker dropped it, so ${to} has nothing to go on with.`);
      if (sent === null) return say(`${from} did not send ${name}. The attacker made this value.`);
      if (action.kind === 'deliver') return say(`${from} sent ${name}, and it arrived unchanged.`);
      return say(`${from} sent ${name}. The attacker ${actionWords(t, stop.message, action).done} on the way, so ${to} now holds a different value.`);
    }
    case 'check': return say(play.session.checks[stop.check] === 'holds' ? 'The assertion is true.' : 'The assertion is false.');
    case 'compute': return say('Nothing is sent here.');
    case 'verify': return say('This check looks at several roles at once. No role can do that in a real run.');
  }
}

/** What the word `forward` in a goal means. */
const LATER = 'This goal asks whether the value stays secret when everything that the roles declare leaks later. It does not.';
const later = ({ text }: { text: string }) => goalKind(text) === 'forward secrecy';

const did = (t: Trace, play: Play) => changed(play.session).map(x => actionWords(t, x.message, x.action).done);

function endings(t: Trace, play: Play): string[] {
  // Whoever still waits does so because of what happened to the others.
  const order = play.session.outcomes.map((o, n) => ({ o, n })).sort((a, b) => Number(a.o.result === 'waiting') - Number(b.o.result === 'waiting'));
  return order.flatMap(({ o, n }) => {
    const role = t.roles[n]!;
    switch (o.result) {
      case 'rejected': return [`${role} rejects at ${lineOf(o.span)}${o.reason ? `: ${o.reason}` : ''}.`];
      case 'waiting': return [`${role} is still waiting for ${o.message === null ? 'a message' : marked(sentName(t, o.message))}.`];
      case 'trapped': return [`${role} hit an instruction that cannot run, at ${lineOf(o.span)}.`];
      case 'exhausted': return [`${role} ran out of gas, stack or memory at ${lineOf(o.span)}.`];
      case 'stopped': return [`${role} did not finish, because the run ended early.`];
      case 'accepted': case 'finished': return [];
    }
  }).concat(play.session.verify?.result === 'rejected' ? [`The check across roles is false at ${lineOf(play.session.verify.span)}. No role noticed, because no role can make that check in a real run.`] : []);
}

/** The whole run in words. Every sentence says what the trace has. Why a goal breaks is scan's own text. */
export function endStory(t: Trace, n: number, play: Play): Story {
  const { goals, moves } = t.cases[n]!, attacker = did(t, play), ends = endings(t, play), first = attacker.length ? [`The attacker ${list(attacker)}.`] : [];
  switch (groupOf(t, n)) {
    case 'attack': {
      const still = untouched(t, n);
      const parts: Part[] = [{ title: 'What the attacker did', text: first.length ? first : [still ? 'It changed no message. It only read what the roles sent.' : `Nothing in this session. The attack is in session ${busySession(t, n)}.`] }];
      if (t.runs[t.cases[n]!.run]!.draws !== t.runs[t.cases[0]!.run]!.draws) parts.push({ text: ['Scan recorded this attack with random values of its own, so its values are not those of the honest run in the list.'] });
      if (ends.length) parts.push({ text: ends });
      for (const g of goals) {
        const goal = t.goals[g]!;
        parts.push({ title: `The goal on ${lineOf(goal.span)}`, text: [`${goal.text}.`, ...later(goal) ? [LATER] : []] });
        parts.push({ title: 'What scan found', text: [goal.reason ? capital(`${goal.reason}.`) : 'This file leaves out the reason that scan gives.'] });
        if (goal.replay) parts.push({ title: 'On the VM', text: [goal.replay.status === 'confirmed' ? 'The attack was replayed on the VM and confirmed.' : `The replay is ${goal.replay.status.replace('_', ' ')}${goal.replay.detail ? `: ${goal.replay.detail}` : ''}.`] });
      }
      const broken = t.goals[goals[0]!]!;
      return { head: still && later(broken) ? `${broken.text.split(' ')[1]} does not survive a later leak` : `This run breaks ${list(goals.map(g => goalKind(t.goals[g]!.text)))}`, parts };
    }
    case 'rejected': return { head: `${list(rejecters(t, play.session)) || 'A role'} ${moves ? 'caught the change' : 'rejects'}`, parts: [{ text: [...first, ...ends] }] };
    case 'waiting': return { head: `${list(play.session.outcomes.flatMap((o, r) => o.result === 'waiting' ? [t.roles[r]!] : []))} never finished`, parts: [{ text: [...first, ...ends] }] };
    case 'stopped': return { head: 'The machine stopped this run', parts: [{ text: [...first, ...ends] }] };
    case 'unnoticed': return { head: 'No role noticed the change', parts: [{ text: [...first, ...ends, ends.length ? 'Every role ran to its end.' : 'Every role ran to its end, and every check that ran was true.'] }, { title: 'Is that an attack?', text: [t.goals.length ? 'This run alone does not say. The goals on the left have the verdicts of scan.' : 'This run alone does not say, and the protocol declares no goal for scan to check.'] }] };
    case 'honest': return ends.length ? { head: 'This fails without an attacker', parts: [{ text: ['Every message arrived as it was sent.', ...ends] }] } : { head: 'Every role ran to its end', parts: [{ text: ['Every message arrived as it was sent, and every check was true.'] }] };
  }
}
