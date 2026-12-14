| Function | Gas used (mean ± std) | Accepted by node (s) | Recorded in a block (s, mean ± std) | Min - max (s) |
|---|---|---|---|---|
| submitManuscript() | 354671 ± 6 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 - 0.00 |
| assignReviewer() | 135350 ± 0 | 0.00 ± 0.00 | 0.00 ± 0.00 | 0.00 - 0.00 |
| verifyManuscript() (eth_call) | 0 (read-only, no transaction) | - | 0.00 ± 0.00 (answer, no block) | - |

| Fee in Gwei at a fixed gas price of | 1 Gwei | 10 Gwei | 30 Gwei |
|---|---|---|---|
| submitManuscript() | 354671 | 3546712 | 10640136 |
| assignReviewer() | 135350 | 1353500 | 4060500 |

verifyManuscript() via eth_call costs nothing. If the same code ran inside a transaction it would use about 27544 gas (estimateGas, includes the base cost of a transaction).

Network: default, chain 31337, blocks 2 to 21, rules: amsterdam. Runs: 10. Gas price really paid: 0.079174 to 0.982966 Gwei (testnet value, not a real cost).
