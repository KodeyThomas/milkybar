import { capital, commandOf, goalKind, lineOf } from '../state/model.ts';
import { copy, Prose, useNow } from '../app/parts.tsx';
import { endStory, stepStory, type Story } from './story.ts';

const Told = ({ story }: { story: Story }) => <><p className="big"><Prose text={story.head} /></p>{story.parts.map((part, n) => <div key={n} className="part">{part.title && <h3>{part.title}</h3>}{part.text.map((text, k) => <p key={k}><Prose text={text} /></p>)}</div>)}</>;

function Command({ text, note }: { text: string; note: string }) {
  const { tell } = useNow();
  return <><h3 className="hrow">See it in the terminal<button className="btn quiet" data-key="y" onClick={() => void copy(text, 'Command copied', tell)}>Copy <kbd>y</kbd></button></h3>
    <div className="cmd">{text.split(/( --\w+ \S+)/).map((bit, n) => n % 2 ? <span key={n}> <span className="nb">{bit.trim()}</span></span> : bit)}</div><p className="small">{note}</p></>;
}

export function Explain() {
  const { trace, state, play } = useNow();
  if (state.goal !== null) {
    const goal = trace.goals[state.goal]!;
    return <Told story={{ head: `${capital(goalKind(goal.text))}: ${goal.verdict}`, parts: [{ title: `The goal on ${lineOf(goal.span)}`, text: [`${goal.text}.`] }, { title: 'What scan says', text: [goal.reason ? capital(`${goal.reason}.`) : 'The reason quotes values, so this file leaves it out.'] }] }} />;
  }
  if (state.missing) {
    const flags = Object.entries(state.missing).map(([name, move]) => ` --${move === 'alter' ? 'tamper' : 'drop'} ${name}`).join('');
    return <><Told story={{ head: 'This mix was not recorded', parts: [{ text: ['With more than three messages, only one change at a time is recorded. This command records the mix.'] }] }} /><Command text={`milkybar debug ${trace.files[0]!.path}${flags}`} note="It opens a new page." /></>;
  }
  if (state.at < play.stops.length - 1) return <Told story={stepStory(trace, play, play.stops[state.at]!)} />;
  return <><Told story={endStory(trace, state.case, play)} /><Command text={commandOf(trace, state.case)} note="The command draws its own values, so they will differ from these." /></>;
}
