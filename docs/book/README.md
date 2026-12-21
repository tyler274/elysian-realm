# As I've Written - The Design and Implementation of the Elysian Realm Operating System

Author: **Tyler Port**

## Building locally

```sh
python3 -B scripts/sync-citations.py
python3 -B scripts/sync-metrics.py --check
mdbook build docs/book
```

All citation tooltips (`theme/cite-tooltip.{css,js}`) and preprocessing
(`scripts/mdbook-cite.py`) operate strictly offline with zero external CDN
requests.
