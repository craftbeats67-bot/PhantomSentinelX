# Database
Scan history and security events are stored with **Room (SQLite)** inside the app
(`app/src/main/java/com/phantom/sentinelx/data/`). Tables: `SecurityEvent`, `DnsRecord`, `IpRecord`,
`FileReport`, `BlockEntry`. Free-text event details are AES-256-GCM encrypted with an Android Keystore key.
The database lives in the app's private storage and is not exported (no schema file is shipped).
