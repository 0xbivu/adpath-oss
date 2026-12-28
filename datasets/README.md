# Synthetic ADPath data

`ground-truth/hybrid.json` is a small native JSON snapshot for offline testing. All names, directory records, evidence labels and authorities are fictional. The deliberately unordered records include AD membership with a cycle, an unverified membership, a sensitive asset, an Entra guest assignment, service identity ownership and a hybrid account link.

`ground-truth/hybrid.expected.json` records manually derived findings, scores, graph summaries and access queries. Treat it as an independent oracle when the model or rule implementation changes. Update expectations only after checking the change against the reviewed product contract. The fixed capture timestamp puts the stale account exactly 90 days past its last activity.

Generate larger native snapshots with `scripts/generate-synthetic.py`. Keep generated datasets and runtime output out of commits.

`nexuscorp/baseline.json` and `nexuscorp/current.json` provide a fictional assessment and retest for the bundled demonstration. Stable identities and relationship IDs support comparisons. The retest retires a stale account, reconciles linked account enablement, removes permissive group nesting, breaks a membership cycle and replaces a guest administrator assignment with a reader assignment. Remaining findings still have evidence in the supplied data.
