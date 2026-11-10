### AES-256-GCM (ms, mean ± sample std)
| File size (MB) | Encrypt | Decrypt | Encrypt + decrypt | n |
|---|---|---|---|---|
| 1 | 2975.3 ± 17.7 | 2992.4 ± 13.4 | 5967.7 ± 24.2 | 30 |
| 5 | 14774.3 ± 54.6 | 14924.0 ± 50.8 | 29698.4 ± 89.1 | 30 |
| 10 | 29559.2 ± 71.9 | 29941.5 ± 195.8 | 59500.7 ± 223.4 | 30 |
| 20 | 58997.7 ± 131.2 | 59603.0 ± 142.9 | 118600.7 ± 200.5 | 30 |

### CP-ABE (ms, mean ± sample std)
| Attributes | Encrypt | Decrypt | Encrypt + decrypt | n |
|---|---|---|---|---|
| 2 | 191.4 ± 3.0 | 1516.1 ± 16.6 | 1707.5 ± 17.8 | 30 |
| 5 | 450.7 ± 5.6 | 3257.1 ± 31.5 | 3707.8 ± 34.3 | 30 |
| 10 | 882.0 ± 9.8 | 6149.2 ± 37.1 | 7031.3 ± 42.2 | 30 |

### Storage overhead by file size (2-attribute policy)
| File size (MB) | Plaintext (bytes) | Package on IPFS (bytes) | Overhead |
|---|---|---|---|
| 1 | 1048576 | 1399479 | 33.46% |
| 5 | 5242880 | 6991883 | 33.36% |
| 10 | 10485760 | 13982391 | 33.35% |
| 20 | 20971520 | 27963403 | 33.34% |

### Storage overhead by number of attributes (1 MB file)
| Attributes | CP-ABE ciphertext (bytes) | Package (bytes) | Overhead (bytes) | Overhead |
|---|---|---|---|---|
| 2 | 912 | 1399476 | 350900 | 33.46% |
| 5 | 1344 | 1400103 | 351527 | 33.52% |
| 10 | 2064 | 1401148 | 352572 | 33.62% |
