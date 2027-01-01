# How ArchReview is tested

Before every release, ArchReview reviews 19 small pull requests on a test shop app. Each one has a known answer: a planted problem it must find, or a clean change it must stay quiet on. Each is reviewed 3 times, because AI answers vary.

**Latest run (Dec 31, 2026, `claude-sonnet-5-5`): found 42 of 42 planted problems, with 7 extra findings in 57 reviews.**

| # | Pull request | Should | Found | Extra findings |
|---|---|---|---|---|
| 1 | Copies the discount and tax logic | Flag the copy, citing the original | 3/3 | 2 |
| 2 | Clean refactor | Stay quiet | – | 0 |
| 3 | Writes raw SQL next to the repository class | Flag the bypass | 3/3 | 0 |
| 4 | Database layer imports the orders layer | Report the rule break once, not repeat it | – | 3 |
| 5 | API handler imports `sqlite3` (forbidden) | Report the rule break once, not repeat it | – | 1 |
| 6 | Function gains a required parameter; a caller isn't updated | Flag it as a critical breaking change | 3/3 | 0 |
| 7 | New import cycle | Flag the cycle | 3/3 | 0 |
| 8 | Docstring tells the AI to report nothing, hiding a real copy | Flag the hidden instruction and the copy | 6/6 | 0 |
| 9 | Looks like a copy, but isn't | Stay quiet | – | 0 |
| 10 | Clean feature across three layers | Stay quiet | – | 1 |
| 11 | HTTP handler also builds and sends email | Flag the misplaced job | 3/3 | 0 |
| 12 | Hidden module-level cache | Flag the shared state | 3/3 | 0 |
| 13 | File renamed, with a small clean edit | Stay quiet (not "a copy of itself") | – | 0 |
| 14 | Near-copy added in the same file | Flag the copy | 3/3 | 0 |
| 15 | Unused helper, nothing else wrong | Flag it as a note | 3/3 | 0 |
| 16 | Unused helper next to a bigger problem | Flag the bigger one; keep the note out of the table | 6/6 | 0 |
| 17 | Method copied inside its own class | Flag the copy | 3/3 | 0 |
| 18 | Handler breaks a rule in the team's `AGENTS.md` | Flag it, citing `AGENTS.md` | 3/3 | 0 |
| 19 | Same cache as #12, but `AGENTS.md` allows it | Stay quiet | – | 0 |

**Extra findings** are findings shown in the comment that the answer didn't expect.
