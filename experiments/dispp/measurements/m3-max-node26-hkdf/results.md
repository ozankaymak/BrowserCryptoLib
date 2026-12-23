# Client computation times

Medians in milliseconds across 100 trials per configuration, following 12 warm-ups. Apple M3 Max, Node v26.3.0. Acar and tSPA use HKDF-SHA512 for storage keys. Authentication includes retrieval and the login step.

| Scheme | Providers | Registration | Retrieval | Login step | Authentication | Authentication p95 |
|---|---:|---:|---:|---:|---:|---:|
| Acar | 1 of 1 | 55.196 | 0.597 | 0.647 | 1.241 | 1.383 |
| Jarecki | 1 of 1 | 5.403 | 2.561 | 6.865 | 9.446 | 9.940 |
| Bicakci | 1 of 1 | 0.517 | 0.480 | 0.004 | 0.484 | 0.528 |
| tSPA | 1 of 1 | 1.463 | 2.642 | 0.003 | 2.645 | 2.973 |
| Gu | 1 of 1 | 1.318 | 2.575 | 6.864 | 9.450 | 10.056 |
| tSPA | 2 of 5 | 6.817 | 5.256 | 0.003 | 5.259 | 5.631 |
| Gu | 2 of 5 | 1.329 | 4.826 | 6.868 | 11.696 | 12.236 |
| tSPA | 5 of 10 | 13.555 | 13.087 | 0.004 | 13.091 | 14.021 |
| Gu | 5 of 10 | 1.366 | 8.307 | 6.892 | 15.189 | 16.040 |

Each total is computed within a trial before taking the median. Component medians may therefore differ from the total when added.

Gu 1 of 1 is a boundary case. Gu delegates password-file creation to the target during registration. See the README for timing boundaries and limitations.