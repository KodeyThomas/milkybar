(() => {
  const data = document.getElementById('trace');
  const trace = MilkybarTrace.validate(JSON.parse(data.textContent));
  data.remove();
  const replay = document.getElementById('replay');
  replay.onclick = () => MilkybarTrace.open(trace, () => replay.focus(), 'Close');
  replay.click();
})();
