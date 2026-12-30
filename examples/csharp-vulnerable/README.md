# Vulnerable ASP.NET Core example

The same API with deliberate weaknesses. **Do not deploy it.** Its credentials are synthetic.

```bash
secureflow scan --root VulnerableOrders.Api  # exit 1
secureflow scan --root VulnerableOrders.Api --claims overstated-claims.json  # exit 1
secureflow scan --root VulnerableOrders.Api --sigma-out sigma --fail-on never
```

[overstated-claims.json](overstated-claims.json) says that injection is prevented. The code shows the
opposite, and the claim is reported as a contradiction. The Sigma rules are drafts to review.
