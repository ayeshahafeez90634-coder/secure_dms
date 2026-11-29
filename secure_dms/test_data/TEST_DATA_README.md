# Test data (contains no real secrets)

* `sample_*.txt`, `sample_budget.csv` - dummy documents for demonstrations.
* Demo accounts created by `python seed_demo.py` (local demo ONLY, never reuse these passwords anywhere):

| Username | Role | Password |
|---|---|---|
| alice | user (owner of the sample documents) | `Demo-Passw0rd-Strong!` |
| bob | user (viewer of the memo) | `Demo-Passw0rd-Strong!` |
| carol | user (editor of the budget) | `Demo-Passw0rd-Strong!` |
| demoadmin | admin | `Demo-Passw0rd-Strong!` |

Real deployments must create the admin with `python manage.py create-admin <name>` and a unique strong password.
