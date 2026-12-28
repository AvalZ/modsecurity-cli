from ModSecurity import ModSecurity
from ModSecurity import RulesSet
from ModSecurity import Transaction
from ModSecurity import LogProperty

import re
import glob
from urllib.parse import urlsplit, urlencode
import typer
from typing import List, Optional
from typing_extensions import Annotated
from enum import Enum

app = typer.Typer()

class Severity(Enum):

  def __new__(cls, *args, **kwds):
    value = len(cls.__members__)
    obj = object.__new__(cls)
    obj._value_ = value
    return obj
  def __init__(self, severity_id, score):
    self.id = severity_id
    self.score = score
 
  EMERGENCY = 0, 0 # not used in CRS
  ALERT     = 1, 0 # not used in CRS
  CRITICAL  = 2, 5
  ERROR     = 3, 4
  WARNING   = 4, 3
  NOTICE    = 5, 2
  INFO      = 6, 0 # not used in CRS
  DEBUG     = 7, 0 # not used in CRS

def get_paranoia_level(rule):
    return next((int(tag.split('/')[1]) for tag in rule.m_tags if 'paranoia-level' in tag), 1)


def version(value: bool):
    if value:
        modsec = ModSecurity()
        print(modsec.whoAmI())
        exit()


def load_files(rules, paths):
    """Load configuration/rule files in order, reporting every failure on stderr.

    Exit with status 1 if any file is rejected: libmodsecurity discards a
    rejected file entirely, so the resulting score would be misleading.
    """
    failed = False
    previous_errors = ""
    for path in paths:
        loaded = rules.loadFromUri(path)
        # getParserError() accumulates messages from all the files loaded so far
        errors = rules.getParserError()
        # A message with a non-negative result is not fatal (e.g. the audit log,
        # which this CLI never writes, cannot be opened by an unprivileged user)
        if loaded < 0:
            failed = True
            typer.echo(f"Error: could not load {path}: {errors.removeprefix(previous_errors).strip()}", err=True)
        previous_errors = errors
    if failed:
        raise typer.Exit(code=1)


def parse_header(header):
    name, separator, value = header.partition(':')
    if not separator or not name.strip():
        raise typer.BadParameter(f"invalid header '{header}', expected 'Name: value'")
    return name.strip(), value.strip()


@app.command()
def parameter(
            payloads: Annotated[List[str], typer.Argument()],
            keys: Annotated[List[str], typer.Option('-k', '--key', help="List of keys for parameters (must match the number of payloads). Defaults to q, q2, q3, ...")] = [],
            request_body: Annotated[typer.FileBinaryRead, typer.Option(help="Request Body file")] = None,
            base_uri: Annotated[str, typer.Option(help="Base URI for payload evaluation")] = "http://www.modsecurity.org/test",
            method: Annotated[str, typer.Option(help="Method")] = "",
            headers: Annotated[List[str], typer.Option('-H', '--header', help="List of headers")] = [],
            paranoia_level: Annotated[int, typer.Option('-PL', '--paranoia-level', help="Paranoia Level")] = 1,
            configs: Annotated[List[str], typer.Option('--config', help="List of additional configuration files (loaded BEFORE rules")] = ['conf/modsecurity.conf', 'conf/crs-setup.conf'],
            rules_path: Annotated[str, typer.Option('--rules', help="Rules location")] = 'coreruleset/rules',
            verbose: Annotated[bool, typer.Option('-v', '--verbose', help="Print matched rules with associated scores")] = False,
            version: Annotated[Optional[bool], typer.Option('-V', '--version', help="Print current ModSecurity version", callback=version)] = None,
            logs: Annotated[bool, typer.Option(help="Print libmodsecurity server logs")] = False):
    modsec = ModSecurity()

    if not logs:
        # disable ModSecurity callback logs
        modsec.setServerLogCb2(lambda x, y: None, LogProperty.RuleMessageLogProperty)

    if not method:
        method = 'POST' if request_body else 'GET'

    if not keys:
        # Distinct names, so that CRS does not detect HTTP Parameter Pollution
        keys = ['q'] + [f'q{i}' for i in range(2, len(payloads) + 1)]
    elif len(keys) != len(payloads):
        raise typer.BadParameter(f"got {len(keys)} key(s) for {len(payloads)} payload(s), the numbers must match")

    parsed_headers = [parse_header(header) for header in headers]

    # A list of pairs (not a dict) preserves repeated keys
    encoded_query = urlencode(list(zip(keys, payloads)))
    full_url = f"{base_uri}?{encoded_query}"
    parsed_url = urlsplit(full_url)

    rules = RulesSet()

    # Unsorted rules cause unexpected behaviors for SETVAR
    rule_files = sorted(glob.glob(f"{rules_path}/*.conf"))
    if not rule_files:
        typer.echo(f"Warning: no rule files (*.conf) found in {rules_path}", err=True)

    # Load basic conf, then rules
    load_files(rules, configs + rule_files)

    transaction = Transaction(modsec, rules)

    # URI
    if verbose:
        print(method, full_url)
    # Send path and query only, as a client does: with an absolute URL, scheme
    # and host end up in REQUEST_FILENAME and match rules against any payload
    request_uri = f"{parsed_url.path or '/'}?{parsed_url.query}"
    transaction.processURI(request_uri, method, "2.0")
    
    # Headers
    parsed_headers.append(("Host", parsed_url.netloc)) # Avoid matching rule 920280
    for name, value in parsed_headers:
        transaction.addRequestHeader(name, value)
    transaction.processRequestHeaders()

    
    # Body
    if request_body:
        body = request_body.read().decode('utf-8')
        transaction.appendRequestBody(body)
        print(body)
    transaction.processRequestBody()

    # Decorate RuleMessages
    for rule in transaction.m_rulesMessages:
        rule.m_severity = Severity(rule.m_severity).score

    if verbose:
        print()
        print("# Matched rules")
        print()
        for rule in transaction.m_rulesMessages:
            print(' + ' if get_paranoia_level(rule) <= paranoia_level else ' - ', end='')
            print(f" {rule.m_ruleId} [+{rule.m_severity}/PL{get_paranoia_level(rule)}] - {rule.m_message}")

    if verbose:
        print("\nTotal Score (from matched rules): ", end="")

    total_score = sum([ rule.m_severity for rule in transaction.m_rulesMessages if get_paranoia_level(rule) <= paranoia_level])
    print(total_score)


if __name__ == "__main__":
    app()
