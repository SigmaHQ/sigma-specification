# Changes and Feature Introduced in V2.2.0

The following is a non-exhaustive list of changes between the v2.1.0 and v2.2.0 specification.

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Generality](#generality)
- [Modifiers](#modifiers)
- [Tags](#tags)
- [Taxonomy](#taxonomy)
- [Correlation](#correlation)
- [Filter](#filter)
- [Rules](#rules)

<!-- mdformat-toc end -->

## Generality

## Modifiers

- `re` : Provides a more detailed definition and descripions
- `fieldref` : Rejects wildcards in the referenced field name, may be followed by `contains`, `startswith`, or `endswith`, and combines with `neq`
- `neq` : Removed the duplicate entry from the numeric modifiers, since `neq` is the generic negation modifier

## Tags

## Taxonomy

- Windows services: Use the real channel names instead of Event Viewer display names or provider names for `dns-client`, `dns-server-analytic`, `dns-server-audit`, `hyper-v-worker`, `kernel-event-tracing`, `security-mitigations` and `vhdmp` [PR #750](https://github.com/SigmaHQ/pySigma/pull/750)

## Correlation

- Add `tags` field

## Filter

- Filters can now reference all available rules by using the `filter.rules: any` declaration [PR #430](https://github.com/SigmaHQ/pySigma/pull/430)

## Rules

- `Lists` and `Maps` : add scalar value
