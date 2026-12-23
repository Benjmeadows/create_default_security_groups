# scripts-for-securitygroup-setup
This project creates PRISMA AIRS AI Supply Chain Security groups in bulk: one security group per model source (Artifactory, Azure, Google Cloud Storage, GitLab, HuggingFace, S3, Local Disk), in as many workspaces as you list in a JSON file.

## Prerequisites

- macOS or Linux
- **Python 3.8 or later**. The script uses only the standard library, so you don't need to install any packages.
- Access to **Strata Cloud Manager** to get your client ID, client secret, TSG ID and the scope name of each workspace
- A **service account** that has a role in every workspace you want to set up
- The **workspaces must already exist**. Create them in **Strata Cloud Manager > Workspace Management**. The script doesn't create workspaces.

Optional: if you're behind a TLS-inspecting corporate proxy, install `truststore` (`pip install truststore`) so that Python trusts your system certificates. You can also set `SSL_CERT_FILE` to a PEM bundle that includes your corporate CA.

## Setup

### 1. Create your `.env` file

Copy the example file:

```bash
cp .env.example .env
```

Open `.env` and fill in these **required** values. Get all of them from **Strata Cloud Manager**:

| Variable | Description |
| --- | --- |
| `MODEL_SECURITY_CLIENT_ID` | Your service account client ID |
| `MODEL_SECURITY_CLIENT_SECRET` | Your service account client secret |
| `TSG_ID` | Your Tenant Service Group ID |

Single-workspace mode (see [Other commands](#other-commands)) also needs:

| Variable | Description |
| --- | --- |
| `SUPPLY_CHAIN_WORKSPACE_NAME` | The workspace's scope name, e.g. `ws_ml_platform_a1b2c3`. You can override it with `--workspace`. |

This script doesn't use the other variables in `.env.example` (`MODEL_SECURITY_API_ENDPOINT`, `MODEL_SECURITY_TOKEN_ENDPOINT`, `MODEL_SECURITY_GROUP_UUID`, `MODEL_URI`, `SCAN_LABELS`). They're for scanning models with the SDK. After you create the groups, copy a UUID from `security_groups.csv` into `MODEL_SECURITY_GROUP_UUID` to scan a model from that group's source.

Variables that are already set in your shell take precedence over values in `.env`. Never commit `.env`.

### 2. Find your workspace scope names

Each workspace has a display name (e.g. `ml-platform`) and a **scope name** (e.g. `ws_ml_platform_a1b2c3`). The script uses the scope name.

List the workspaces your service account can see:

```bash
python create_security_groups.py --list-workspaces
```

```
1 workspace(s):
  ml-platform             ws_ml_platform_a1b2c3         active
```

You can also find the scope name in **Workspace Management**: click the workspace's name and look for **Scope Name**.

If a workspace is missing from this list, your service account has no role in it. Assign one in **Identity & Access Management**.

### 3. Define your security groups in `workspaces.json`

Copy the example file:

```bash
cp workspaces.example.json workspaces.json
```

Open `workspaces.json` and replace the example scope names with your own. `workspaces.json` is listed in `.gitignore`, so your workspace names stay local.

The script loops over every workspace in `workspaces` and creates every security group listed in its `sources`. For example:

```json
{
  "workspaces": [
    {
      "scope_name": "ws_ml_platform_a1b2c3",
      "group_prefix": "ml-platform",
      "sources": [
        { "source": "Artifactory",          "name": "ml-platform-artifactory",  "description": "Models pulled from JFrog Artifactory" },
        { "source": "Azure",                "name": "ml-platform-azure",        "description": "Models stored in Azure Blob Storage" },
        { "source": "Google Cloud Storage", "name": "ml-platform-gcs",          "description": "Models stored in Google Cloud Storage" },
        { "source": "GitLab",               "name": "ml-platform-gitlab",       "description": "Models stored in GitLab repositories" },
        { "source": "HuggingFace",          "name": "ml-platform-hugging-face", "description": "Models from Hugging Face" },
        { "source": "S3",                   "name": "ml-platform-s3",           "description": "Models stored in AWS S3" },
        { "source": "Local Disk",           "name": "ml-platform-local",        "description": "Models scanned from local disk" }
      ]
    }
  ]
}
```

Workspace fields:

| Field | Required | Description |
| --- | --- | --- |
| `scope_name` | Yes | The workspace's scope name (see step 2) |
| `group_prefix` | No | Used to name groups that have no `name`: `<group_prefix>-<source>`, e.g. `ml-platform-s3`. Defaults to `scope_name`. |
| `sources` | Yes | `"all"`, or a list of sources (see below) |

Each item in `sources` is either a source name or an object:

| Form | Example | Group name |
| --- | --- | --- |
| Source name | `"S3"` | `<group_prefix>-s3` |
| Object | `{ "source": "S3", "name": "team-a-s3", "description": "..." }` | `team-a-s3` |

In the object form, `name` and `description` are optional. You can mix both forms in one list. `"sources": "all"` creates one group for each source, using the default names.

Supported sources (not case-sensitive; spaces, `-` and `_` are ignored):

| Model Source (UI) | You can write | API value |
| --- | --- | --- |
| Artifactory | `Artifactory` | `ARTIFACTORY` |
| Azure | `Azure` | `AZURE` |
| Google Cloud Storage | `Google Cloud Storage`, `GCS` | `GCS` |
| GitLab | `GitLab` | `GITLAB` |
| HuggingFace | `HuggingFace`, `Hugging Face` | `HUGGING_FACE` |
| S3 | `S3`, `AWS S3` | `S3` |
| Local Disk | `Local Disk`, `Local` | `LOCAL` |

To set up more workspaces, add more entries to `workspaces`. Each workspace can be listed only once, and each group name can appear only once in a workspace.

### 4. Preview the changes (dry run)

```bash
python create_security_groups.py --config workspaces.json
```

This is read-only. It shows what would be created and what already exists:

```
== workspace ws_ml_platform_a1b2c3
  [dry-run] would create group ml-platform-artifactory (ARTIFACTORY)
  [dry-run] would create group ml-platform-azure (AZURE)
  [skip]    ml-platform-s3 already exists (3f2a9c1e-7b4d-4e8a-9c6f-1d2e3f4a5b6c)
  ...
```

### 5. Create the groups

```bash
python create_security_groups.py --config workspaces.json --apply
```

The script does the following:

1. Authenticates with your service account.
2. Checks that your service account can see every `scope_name` in the file. If it can't see one, the script stops before creating anything. An unknown workspace would otherwise send the groups to the default workspace.
3. For each workspace, creates every group that doesn't exist yet. A group that already exists (same name in the same workspace) is skipped, so you can safely run the script again.
4. Writes every group's name and UUID to `security_groups.csv`.

Example `security_groups.csv`:

```
scope_name,source_type,name,uuid,action
ws_ml_platform_a1b2c3,S3,ml-platform-s3,3f2a9c1e-7b4d-4e8a-9c6f-1d2e3f4a5b6c,existing
ws_ml_platform_a1b2c3,GITLAB,ml-platform-gitlab,<uuid>,created
```

Use a group's `uuid` as `MODEL_SECURITY_GROUP_UUID` when scanning a model from that source with the SDK. If any group fails to be created, the script marks it as `failed HTTP <status>` and exits with code 1.

Optional overrides:

```bash
python create_security_groups.py --config workspaces.json --apply --out groups.json   # write JSON instead of CSV
python create_security_groups.py --config other.json --apply                          # use a different config file
```

## Removing the groups

To delete the groups defined in your config, add `--delete`. Like creating, it's a dry run until you add `--apply`.

Preview what would be deleted:

```bash
python create_security_groups.py --config workspaces.json --delete
```

```
== workspace ws_ml_platform_a1b2c3
  [dry-run] would delete group ml-platform-artifactory (ARTIFACTORY) uuid=...
  [skip]    ml-platform-gitlab (GITLAB) not found
  ...
```

Delete them:

```bash
python create_security_groups.py --config workspaces.json --delete --apply
```

The script deletes a group only when both its **name** and its **source type** match an entry in the config. It never deletes:

- groups that aren't in the config
- a workspace's built-in `Default ...` groups, even if the config names one

The results are written to `deleted_security_groups.csv`, so `security_groups.csv` is left unchanged. To delete only some groups, run `--delete` with a config that lists only those groups, e.g. `--config cleanup.json`.

**Deletes are soft deletes.** The API has no permanent delete, and neither does the SDK's `delete_security_group`. A deleted group is marked `is_tombstone: true` and disappears from the API's group list and from `--list`, but it still exists, and you can still fetch it by UUID. Strata Cloud Manager may keep showing it, without its source. To remove it from Strata Cloud Manager too, delete it there (**AI Security > AI Supply Chain > Configurations > Security Groups**). The script has no way to restore a deleted group.

You can reuse a deleted group's name: running the config again without `--delete` recreates the group under the same name. The new group gets a **new UUID**, so update any `MODEL_SECURITY_GROUP_UUID` that pointed to the old one.

## Other commands

| Command | Description |
| --- | --- |
| `python create_security_groups.py --list-workspaces` | List the workspaces your service account can see (read-only) |
| `python create_security_groups.py --list` | List the security groups in `SUPPLY_CHAIN_WORKSPACE_NAME` (read-only) |
| `python create_security_groups.py --list --workspace <scope_name>` | List the security groups in another workspace |
| `python create_security_groups.py --source-types S3,GCS` | Single-workspace mode: preview groups for `SUPPLY_CHAIN_WORKSPACE_NAME`. Add `--apply` to create them and `--prefix <name>` to change the name prefix. |

## Troubleshooting

| Error | Fix |
| --- | --- |
| `missing required environment variable ...` | Set the variable in `.env`. |
| `auth failed HTTP 401` | Check `MODEL_SECURITY_CLIENT_ID`, `MODEL_SECURITY_CLIENT_SECRET` and `TSG_ID`. |
| `not a workspace this service account can see: ...` | Check the scope name with `--list-workspaces`. Make sure you used the scope name, not the display name, and that the service account has a role in the workspace. |
| `unknown source '...'` | Use one of the sources from the table in step 3. |
| `workspace '...' is listed twice` / `defines group '...' twice` | Remove the duplicate entry from the config. |
| `cannot read config ...` | Check that the file exists and is valid JSON. |
| `listing security groups in ... failed HTTP 403` | Make sure the service account's role in that workspace includes AI Supply Chain Security. |
| `[FAIL] <group> ... HTTP 4xx` | Read the error message that is printed. Fix the cause and run the script again; groups that were already created are skipped. |
| `[FAIL] <group> ... uuid=...: HTTP 4xx` (with `--delete`) | Read the error message that is printed. The group may still be in use, or the service account may not have delete permission. Groups that were already deleted show as `not found` on the next run. |
| `--delete only works with --config` | Add `--config workspaces.json`. |
| `[wait] rate limited on ...` | Nothing to do. The API returned HTTP 429, and the script waits as long as the API asks, doubling the wait each time (up to 30s), for up to 6 retries. |
| `[FAIL] ... HTTP 429` / `RATE_LIMIT_EXCEEDED` | The API was still rate-limiting after every retry. Wait a minute and run the same command again. Groups that were already created are skipped. |
| `CERTIFICATE_VERIFY_FAILED` | You're behind a TLS-inspecting proxy. Install `truststore` or set `SSL_CERT_FILE` (see Prerequisites). |
