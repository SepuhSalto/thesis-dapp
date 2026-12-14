### AES-256-GCM, our own implementation (ms, mean ± sample std)
| File size (MB) | Encrypt | Decrypt | Encrypt + decrypt | n |
|---|---|---|---|---|
| 1 | 3049.5 ± 32.4 | 3015.1 ± 25.8 | 6064.5 ± 48.3 | 30 |
| 5 | 15128.4 ± 93.2 | 15048.3 ± 85.3 | 30176.7 ± 146.7 | 30 |
| 10 | 30416.0 ± 178.5 | 30295.9 ± 208.1 | 60712.0 ± 321.5 | 30 |
| 20 | 60612.1 ± 286.1 | 60302.8 ± 293.8 | 120914.9 ± 488.7 | 30 |

### AES-256-GCM, cryptography library (OpenSSL) (ms, mean ± sample std)
| File size (MB) | Encrypt | Decrypt | Encrypt + decrypt | n |
|---|---|---|---|---|
| 1 | 0.8 ± 0.1 | 0.5 ± 0.0 | 1.3 ± 0.1 | 30 |
| 5 | 3.9 ± 0.1 | 2.0 ± 0.1 | 5.9 ± 0.2 | 30 |
| 10 | 8.0 ± 0.3 | 4.1 ± 0.2 | 12.2 ± 0.4 | 30 |
| 20 | 15.2 ± 0.4 | 7.6 ± 0.3 | 22.9 ± 0.5 | 30 |

### Full pipeline, 2-attribute policy, without the blockchain transaction (ms, mean ± sample std)
| AES | File size (MB) | With IPFS | Upload total | Open total | of which IPFS upload | of which IPFS download | n |
|---|---|---|---|---|---|---|---|
| scratch | 1 | no | 3548.6 ± 21.6 | 4523.3 ± 26.1 | - | - | 30 |
| scratch | 5 | no | 15483.0 ± 58.8 | 16448.0 ± 67.1 | - | - | 30 |
| scratch | 10 | no | 30617.0 ± 183.6 | 31408.9 ± 108.7 | - | - | 30 |
| scratch | 20 | no | 60987.9 ± 451.3 | 61316.2 ± 288.2 | - | - | 30 |
| library | 1 | no | 498.4 ± 4.2 | 1470.3 ± 8.8 | - | - | 30 |
| library | 5 | no | 515.7 ± 3.9 | 1497.0 ± 8.6 | - | - | 30 |
| library | 10 | no | 531.6 ± 3.7 | 1502.0 ± 9.0 | - | - | 30 |
| library | 20 | no | 571.6 ± 5.2 | 1540.4 ± 9.6 | - | - | 30 |
| library | 1 | yes | 2458.3 ± 337.2 | 2918.1 ± 29.4 | 1961.9 ± 336.5 | 1456.7 ± 28.8 | 10 |
| library | 5 | yes | 3467.5 ± 366.8 | 3508.2 ± 164.1 | 2957.6 ± 365.8 | 2037.3 ± 163.8 | 10 |

### CP-ABE (ms, mean ± sample std)
| Attributes | Encrypt | Decrypt | Encrypt + decrypt | n |
|---|---|---|---|---|
| 2 | 189.0 ± 2.0 | 1458.7 ± 8.3 | 1647.7 ± 9.1 | 30 |
| 5 | 438.5 ± 3.1 | 3220.7 ± 18.9 | 3659.2 ± 18.8 | 30 |
| 10 | 854.5 ± 4.7 | 6099.4 ± 19.6 | 6953.9 ± 19.4 | 30 |

### Storage overhead by file size (2-attribute policy)
| File size (MB) | Plaintext (bytes) | Package on IPFS (bytes) | Overhead |
|---|---|---|---|
| 1 | 1048576 | 1399479 | 33.46% |
| 5 | 5242880 | 6991883 | 33.36% |
| 10 | 10485760 | 13982391 | 33.35% |
| 20 | 20971520 | 27963403 | 33.34% |

### Where the storage overhead comes from (bytes)
| File size (MB) | Total overhead | base64 | CP-ABE + wrapped key | AES-GCM tag | JSON, policy, IV | base64 share |
|---|---|---|---|---|---|---|
| 1 | 350903 | 349848 | 944 | 16 | 95 | 99.70% |
| 5 | 1749003 | 1747948 | 944 | 16 | 95 | 99.94% |
| 10 | 3496631 | 3495576 | 944 | 16 | 95 | 99.97% |
| 20 | 6991883 | 6990828 | 944 | 16 | 95 | 99.98% |

### Storage overhead by number of attributes (1 MB file)
| Attributes | CP-ABE ciphertext (bytes) | Package (bytes) | Overhead (bytes) | Overhead |
|---|---|---|---|---|
| 2 | 912 | 1399476 | 350900 | 33.46% |
| 5 | 1344 | 1400103 | 351527 | 33.52% |
| 10 | 2064 | 1401148 | 352572 | 33.62% |
