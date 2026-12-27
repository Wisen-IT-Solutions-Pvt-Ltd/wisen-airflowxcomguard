# Security

## During an inspection

- Types are recognized through `type(value)` and read with the methods of the built-in base classes.
  An overridden `__len__`, `__iter__`, `__repr__`, `__class__` or property does not run.
- Generators and iterators are not consumed, files are not read, and nothing is unpickled.
- The traversal is not recursive. It is limited by `max_depth`, `max_nodes` and
  `max_inspection_bytes`, and recognizes cycles.
- Long texts are measured in pieces.
- The payload is not changed.

The guard trusts installed libraries: it asks real pandas and NumPy objects for their dimensions,
and gives single values such as dates to Airflow's own serializers.

## Code that you choose

These options run code beyond that: `AirflowSerializer(run_custom_serializers=True)`, custom rules,
custom serializers and `on_report`. Regular expressions of your own can be slow on long texts, of
which at most the first 8192 characters are searched.

## Reports, logs and exceptions

They contain paths, type names, numbers and names of rules, but no values. Dictionary keys are part
of a path. Keys that look like a credential or are longer than 64 characters are masked, control
characters are escaped. Custom rules are responsible for their own messages.

`InspectionContext.value` gives custom rules the payload itself.

## Detection of credentials

By default, field names are checked: `password`, `secret`, `api_key`, `access_token`, `private_key`,
`authorization`, `connection_string`, `client_secret` and similar, in any common spelling. With
`detect_secret_values`, texts are also searched for private keys, AWS, GitHub, Slack and Google keys,
JSON Web Tokens, authorization headers, and URLs with a password or signature.

This is a heuristic. A credential in a field called `value` is not found by its name, and a harmless
`token` is reported. It does not replace a data-loss prevention system.

## Network and files

Only `XComAuditor.scan` and `xcomguard audit --base-url` open a connection, to the address you give.
The credentials are read from the environment, never from command line options, and do not appear in
messages. There is no telemetry.
