# Scenario manifests

One JSON file per scenario of the [scenario catalogue](../../labs/scenarios/README.md#catalogue): `S00.json` … `S36.json`.
A manifest says what to load, in which order, and how to prepare Security Onion (SO) first.
Hashes, rule ids and expected alert counts are not here: they belong to each data item, in [catalog/](../catalog/).

The manifests name the attacks, so they are for instructors. `ingest` and `--list` don't show titles or roles to students.

`pipeline/manifest.py` checks these rules every time it reads a manifest, and the unit tests check all 20.

## Fields

| Field | Required | Value |
|---|---|---|
| `id` | yes | `S` and two digits, the same as the file name |
| `family` | yes | The start of the id: `S0`, `S1`, `S2` or `S3` |
| `title` | yes | Name of the scenario |
| `priority` | yes | `P1` (a lab needs it) or `P2` (adds variety) |
| `status` | yes | See [Status](#status) |
| `labs` | yes | Labs that load it: `["L1", "L2"]`, `["capstone"]`, or `[]` |
| `card` | yes | Path of the scenario card from the repository root, or `null` |
| `items` | yes | Data to load, in load order. See [Items](#items) |
| `partial_items` | no | References of data that covers only part of a `no-data` scenario. Never loaded |
| `so_prepare` | yes | What SO needs before the data goes in. See [Preparing SO](#preparing-so) |
| `checks` | yes | Checks on the whole scenario. See [Checks](#checks). May be `[]` |
| `missing` | if `partial` | What hasn't been measured yet |
| `rework` | if `no-data` | What data would fill the gap. Shown after "Data needed:" when somebody runs the scenario |
| `notes` | yes | Anything the instructor should know. May be `""` |

Any other field is an error, so a typing mistake doesn't go unnoticed.

## Status

| Status | Meaning | `items` |
|---|---|---|
| `ready` | All its data has been measured in SO | At least one |
| `partial` | The data can be loaded, but some results haven't been measured | At least one |
| `no-data` | No data yet. Hidden in `--list`. Both actions print `rework` and exit with code 3 | `[]` |

## Items

```json
{"ref": "cicids:cic-10", "role": "customer A, background"}
```

- `ref`: `<source>:<id>` of a catalogue item. Always the full form, and each item once.
- `role`: what the item is for in this scenario.
- `optional`: `true` if the item is loaded only with `--with-optional`. Leave it out otherwise.

## Preparing SO

| Setting | Value |
|---|---|
| `home_net_add` | `"from_items"`: the `home_net` of the items, as networks (`198.71.247.91/32`). Or a list of networks |
| `sigma_rules` | `"from_items"`: the `so_rules` of the EVTX items. Or a list of rule ids |
| `suricata_rules` | A list of rule numbers (SIDs) that SO has off by default, for example `["2009582"]` |

An item that is left out (optional) adds nothing.

## Checks

A check is a fact about the scenario that alert counts don't show. All three keys are required:

| Key | Value |
|---|---|
| `name` | What the check proves |
| `query` | The query to run in SO |
| `expected` | The right answer |

All the lists are empty for now.
