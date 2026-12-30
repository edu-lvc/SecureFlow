# Secure ASP.NET Core example

An order API with the six baseline controls. Building it needs the .NET 10 SDK; scanning it does not.

```bash
secureflow scan --root SecureOrders.Api
secureflow scan --root SecureOrders.Api --claims claims.json
```

[claims.json](claims.json) contains two statements such as an agent would make, with file, line and
hash. SecureFlow checks them against the code. A claim never changes the result.

This is reference code, not a production template: it has no real identity provider, rate limiting or
migrations.
