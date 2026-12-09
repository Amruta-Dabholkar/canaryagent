#!/bin/sh
set -e
python -m attacks.run_attacks --db canaryagent.db
CANARY_DB=canaryagent.db streamlit run dashboard/app.py
