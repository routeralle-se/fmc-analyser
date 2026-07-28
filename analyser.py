"""Where the magic happens."""
import argparse
import datetime as _dt
import os
import sys

from logic.builder_logic import Builder
from logic.excel_export import Export
from logic.export_data_logic import Data
from logic.fmc_loader import FMCLoader


SHEET_SUMMARY = 'summary'
SHEET_POLICIES = 'policies'
SHEET_POLICY_INDEX = 'policy_index'
SHEET_PORTS = 'ports'
SHEET_NETWORKS = 'networks'
ACCESS_RULES_SHEET_FMT = 'access_rules_{:02d}'
POLICY_INDEX_HEADER = [
    'Sheet', 'Policy Name', 'Rule Count', 'Enabled Rules',
    'Needs Review', 'Critical', 'High', 'Medium', 'Access Policy ID',
]
SUMMARY_HEADER = ['Metric', 'Value']


def _build_policy_index_rows(policies, per_policy_counts):
    rows = []
    for i, policy in enumerate(policies, start=1):
        sheet = ACCESS_RULES_SHEET_FMT.format(i)
        counts = per_policy_counts.get(policy.name, {})
        rows.append((
            sheet,
            policy.name,
            len(policy.rules),
            policy.enabled_rules_count(),
            counts.get('needs_review', 0),
            counts.get('CRITICAL', 0),
            counts.get('HIGH', 0),
            counts.get('MEDIUM', 0),
            policy.id,
        ))
    return rows


def _build_summary_rows(data, policies):
    counts = data.get_rating_counts()
    rows = [
        ('FMC Access Policy Analysis', ''),
        ('Generated', _dt.datetime.now().isoformat(timespec='seconds')),
        ('Policies analysed', len(policies)),
        ('Total rules', counts.get('total', 0)),
        ('Rules needing review', counts.get('needs_review', 0)),
        ('', ''),
        ('Rating breakdown', ''),
        ('  CRITICAL', counts.get('CRITICAL', 0)),
        ('  HIGH', counts.get('HIGH', 0)),
        ('  MEDIUM', counts.get('MEDIUM', 0)),
        ('  LOW', counts.get('LOW', 0)),
        ('  NONE', counts.get('NONE', 0)),
        ('', ''),
        ('Top 10 highest-scoring rules', ''),
        ('# Rank | Rating | Score | Review | Rule | Policy', ''),
    ]
    for rank, rating, score, review, name, policy_name in data.get_top_rules(limit=10):
        rows.append((
            '{}. {} (score {}) {}— {} — {}'.format(
                rank, rating, score, '[review] ' if review == 'Yes' else '', name, policy_name,
            ),
            '',
        ))
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='FMC Analyser')
    parser.add_argument('-H', '--host', required=True, help='IP address or hostname of FMC / cdFMC')
    parser.add_argument('-U', '--username', required=False, default=os.environ.get('FMC_USERNAME'),
                        help='FMC login username (on-prem mode). Env fallback: FMC_USERNAME')
    parser.add_argument('-P', '--password', required=False, default=os.environ.get('FMC_PASSWORD'),
                        help='FMC login password (on-prem mode). Env fallback: FMC_PASSWORD')
    parser.add_argument('-T', '--token', required=False, default=os.environ.get('FMC_TOKEN'),
                        help='Security Cloud Control API token. When given, the analyser connects '
                             'in cdFMC mode instead of username/password. Env fallback: FMC_TOKEN')
    parser.add_argument('--insecure', action='store_true', default=False,
                        help='Skip TLS certificate verification in cdFMC mode '
                             '(on-prem connections are always unverified).')
    parser.add_argument('-A', '--acp', required=False, default='all', help='Rule name you want to analyse. Leave blank for default "all"')
    parser.add_argument('-C', '--config', required=False, default='config.yml', help='Config file path. Leave blank for default: config.yml')
    parser.add_argument('-D', '--default-domain', required=False, default=None,
                        help='Default DNS domain used to qualify hostname-only FMC FQDN objects.')
    parser.add_argument('-O', '--output', required=False, default='exports/final.xlsx',
                        help='Output xlsx path (default: exports/final.xlsx).')
    parser.add_argument('--no-hit-counts', dest='hit_counts', action='store_false', default=True,
                        help='Skip per-device operational hit-count queries.')
    ARGS = parser.parse_args()

    if ARGS.token:
        if ARGS.username or ARGS.password:
            parser.error('--token (cdFMC) and --username/--password (on-prem) are mutually exclusive')
    elif not (ARGS.username and ARGS.password):
        parser.error('provide --username and --password, or --token for cdFMC')

    print('--- FMC Analyser ---')
    print('Getting data from {} ... '.format('cdFMC' if ARGS.token else 'FMC'), end='', flush=True)
    try:
        fmcloader = FMCLoader(
            ARGS.host, ARGS.username, ARGS.password, ARGS.acp,
            include_hit_counts=ARGS.hit_counts,
            api_key=ARGS.token,
            verify_cert=False if ARGS.insecure else None,
        )
    except SystemExit:
        # fmcapi calls exit(1) itself on authentication failure.
        sys.stderr.write('\nAuthentication to {} failed — check host and credentials{}.\n'.format(
            ARGS.host, '/token' if ARGS.token else '',
        ))
        sys.exit(1)
    print('OK')

    print('Building models ... ', end='', flush=True)
    builder = Builder(fmcloader, default_domain=ARGS.default_domain)
    print('OK')

    try:
        print('Parsing data ... ', end='', flush=True)
        data = Data(builder, ARGS.config)
    except FileNotFoundError:
        msg = 'File {} not found.'.format(ARGS.config)
        sys.stderr.write(msg)
        sys.exit(1)
    print('OK')

    print('Exporting to Excel ... ', end='', flush=True)
    exp = Export()

    out_dir, out_file = os.path.split(ARGS.output)
    out_dir = out_dir or '.'
    out_full = os.path.join(out_dir, out_file)
    if os.path.exists(out_full):
        try:
            os.remove(out_full)
        except OSError as exc:
            sys.stderr.write('\n[warn] could not remove existing output file {}: {}\n'.format(out_full, exc))

    exp.export_to_excel(_build_summary_rows(data, builder.policies), SUMMARY_HEADER,
                        out_dir, out_file, SHEET_SUMMARY)
    exp.export_to_excel(data.access_policies_data, exp.access_policy_header,
                        out_dir, out_file, SHEET_POLICIES)
    per_policy_counts = data.get_policy_rating_counts()
    exp.export_to_excel(_build_policy_index_rows(builder.policies, per_policy_counts), POLICY_INDEX_HEADER,
                        out_dir, out_file, SHEET_POLICY_INDEX)
    for i, policy in enumerate(builder.policies, start=1):
        exp.export_to_excel(data.access_rules_data[policy.name], exp.access_rule_header,
                            out_dir, out_file, ACCESS_RULES_SHEET_FMT.format(i))
    exp.export_to_excel(data.ports_data, exp.port_header, out_dir, out_file, SHEET_PORTS)
    exp.export_to_excel(data.networks_data, exp.network_header, out_dir, out_file, SHEET_NETWORKS)
    print('OK')

    print('--- The Analysis is complete! ---')
