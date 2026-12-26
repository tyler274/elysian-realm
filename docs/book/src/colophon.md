# Colophon

*The Design and Implementation of the Elysian Realm Operating System - As I've Written*
is authored by **Tyler Port**, credited here under the name
**“Eliezer ben Moshe”**.

The credit carries an intentional play on sound: **Eli-ezer**
(*אליעזר*, “God is my help”) echoes **Ely-sia**, while **ben Moshe**
(*בן משה*) simply means **son of Moshe (Moses)**.

## Personal Note & Acknowledgements

Tyler Port's Bar Mitzvah Torah portion was **Numbers 13**, read at the
**Western Wall annex** in a private ceremony in **Jerusalem**.

With deep respect for independent operating-system craftsmanship, this book
also nods to **TempleOS** by **Terry A. Davis**, a remarkable solo effort
built from first principles out of pure dedication to computing.

## Production Notes

- **Typesetting & Book Build:** Generated strictly offline with `mdBook` and
  `scripts/mdbook-cite.py`, using accessible hover/focus/Escape citation
  popovers (`theme/cite-tooltip.{css,js}`) with zero external network calls.
- **Verification Snapshot:** Quantitative figures are synchronized from the
  kernel's monotonic proof and TCB ratchets via `scripts/sync-metrics.py`.
- **Companion Papers:** Papers P1–P8 live under `docs/papers/` as
  shell-escape-free LaTeX sources packaged deterministically by
  `docs/papers/arxiv-package.sh`.
