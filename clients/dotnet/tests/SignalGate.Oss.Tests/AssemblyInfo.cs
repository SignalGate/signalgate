using Xunit.Sdk;
using Xunit.v3;

// One test at a time: the deadline tests measure wall-clock bounds of 100 ms,
// which tests running side by side would blur.
[assembly: Parallelization(Mode = ParallelMode.None)]
