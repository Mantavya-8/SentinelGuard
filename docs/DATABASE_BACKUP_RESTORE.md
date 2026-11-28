# Database backup and restore

Run from the selected application environment. Give new output filenames for both commands.

```
python -m flask --app app backup D:\Backups\sentinelguard-snapshot.sqlite3
python -m flask --app app restore-copy D:\Backups\sentinelguard-snapshot.sqlite3 D:\Staging\sentinel.sqlite3
```


Online backup uses SQLite's copy API and verifies integrity. Restore checks the snapshot, creates a new file, and applies migrations. To start with the restored copy, stop the current instance, configure SENTINELGUARD_INSTANCE to the staging directory, and start Waitress. Store backups under access controls equivalent to the original evidence. Retain the deployment's signing secret separately when cookie continuity is required.

For routine event retention:

```
python -m flask --app app retain --days 90
```


This deletes old events without alert evidence references. Periodic scheduling is deployment-specific.
