HubSpot marketplace foundations — September 17, 2026

Local release candidate. Validate against a real HubSpot test account before production activation.

Adds an AES-GCM grant-store persistence wrapper with per-grant/owner/provider/field authenticated data. Requires an externally managed key. Legacy plaintext reads are opt-in for migration; saves always encrypt. Plan key backup/rotation before activation.
