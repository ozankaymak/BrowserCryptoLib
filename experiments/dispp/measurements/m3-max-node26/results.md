# Client computation times

Medians in milliseconds across 100 trials per configuration, following 12 warm-ups. Apple M3 Max, Node v26.3.0. Authentication includes retrieval and the login step.

| Scheme | Providers | Registration | Retrieval | Login step | Authentication | Authentication p95 |
|---|---:|---:|---:|---:|---:|---:|
| Acar | 1 of 1 | 72.370 | 10.667 | 0.674 | 11.345 | 11.990 |
| Jarecki | 1 of 1 | 5.486 | 2.599 | 6.986 | 9.632 | 10.249 |
| Bicakci | 1 of 1 | 0.575 | 0.494 | 0.004 | 0.498 | 0.580 |
| tSPA | 1 of 1 | 11.510 | 12.707 | 0.006 | 12.714 | 13.531 |
| Gu | 1 of 1 | 1.366 | 2.618 | 7.015 | 9.684 | 10.266 |
| tSPA | 2 of 5 | 56.777 | 25.292 | 0.006 | 25.300 | 26.818 |
| Gu | 2 of 5 | 1.380 | 4.932 | 6.974 | 11.908 | 12.548 |
| tSPA | 5 of 10 | 113.719 | 63.306 | 0.008 | 63.312 | 67.042 |
| Gu | 5 of 10 | 1.434 | 8.451 | 7.106 | 15.585 | 16.829 |

Each total is computed within a trial before taking the median. Component medians may therefore differ from the total when added.

Gu 1 of 1 is a boundary case. Gu delegates password-file creation to the target during registration. See the README for timing boundaries and limitations.
