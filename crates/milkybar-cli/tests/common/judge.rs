use std::num::NonZero;
use std::thread;

/// What `judge` finds in each of `roots`, which are shared out over all cores.
pub fn judge_all<T: Sync, F: Send>(roots: &[T], judge: impl Fn(&T) -> F + Sync) -> Vec<F> {
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let share = |worker| {
        let roots = roots.iter().skip(worker).step_by(workers);
        roots.map(&judge).collect::<Vec<_>>()
    };
    thread::scope(|scope| {
        let running: Vec<_> = (0..workers)
            .map(|worker| scope.spawn(move || share(worker)))
            .collect();
        (running.into_iter())
            .flat_map(|worker| worker.join().expect("a judge does not panic"))
            .collect()
    })
}
