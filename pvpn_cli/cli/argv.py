"""Command-line preprocessing that argparse cannot express on its own."""

# Global options that take their value as the next token.
_GLOBAL_VALUE_OPTIONS = ("--config-dir", "--redirect-logs")
_HELP_FLAGS = ("-h", "--help")
# Subcommands whose positionals can be a server ID, mapped to their options
# that take a value.
_SERVER_ID_COMMANDS = {
    "connect": ("--port",),
    "set-default-connect": (),
}


def protect_server_id_argv(argv):
    """Keep a server ID that starts with '-' from being parsed as an option.

    Proton logical server IDs are base64url, so roughly one in 64 starts with
    '-' (for example '-5sAC4Hr...=='). argparse reads such a token as an
    unknown option and fails with "the following arguments are required:
    server", so Quick Connect broke whenever the fastest server had such an ID.

    The subcommand options are moved in front of a '--' separator, which makes
    every token after it positional. Callers keep their argument order, so the
    privileged service whitelist and the elevation re-launches stay unchanged.
    """
    argv = list(argv)
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in _GLOBAL_VALUE_OPTIONS:
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        break
    if index >= len(argv) or argv[index] not in _SERVER_ID_COMMANDS:
        return argv

    value_options = _SERVER_ID_COMMANDS[argv[index]]
    head, tail = argv[:index + 1], argv[index + 1:]
    if "--" in tail:
        return argv  # The caller already separated options from positionals.

    options, positionals = [], []
    position = 0
    while position < len(tail):
        token = tail[position]
        if token in _HELP_FLAGS:
            options.append(token)
        elif token in value_options and position + 1 < len(tail):
            options.extend(tail[position:position + 2])
            position += 1
        elif any(token.startswith(option + "=") for option in value_options):
            options.append(token)
        else:
            positionals.append(token)
        position += 1
    return head + options + ["--"] + positionals
