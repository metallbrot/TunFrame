"""config.yaml handling in main.py: DNSExfiltrator configurations, durations, replays, validation."""
import pytest

import main
from config.network_model import NetworkModel, parse_network_model
from detection import evaluate as ev


def exfil_configs(**dnsexfil):
    """main.get_dnsexfiltrator_configs() for an enabled dnsexfiltrator block, keyed by name."""
    block = {'enabled': True, 'baseline': {'domains': ['t.com']}, **dnsexfil}
    return {c['name']: c for c in main.get_dnsexfiltrator_configs({'dnsexfiltrator': block})}


# --- DNSExfiltrator configurations -------------------------------------------------------------

SWEEP_CFG = dict(baseline={'throttle': 0, 'label_max_size': 50, 'domains': ['tunnel.com']},
                 sweeps=[{'name': 's', 'parameter': 'throttle', 'values': [5]}],
                 profiles=[{'name': 'p', 'encoding': 'hex'}])


def test_profiles_inherit_the_baseline():
    p = exfil_configs(**SWEEP_CFG)['p']
    assert {k: p[k] for k in ('domains', 'throttle', 'label_max_size', 'encoding')} == \
        {'domains': ['tunnel.com'], 'throttle': 0, 'label_max_size': 50, 'encoding': 'hex'}


def test_configurations_are_tagged_with_their_dashboard_group():
    groups = {n: (c.get('_group'), c.get('_kind')) for n, c in exfil_configs(**SWEEP_CFG).items()}
    assert groups['baseline'] == ('Baseline', 'baseline')
    assert groups['s_throttle_5'] == ('s', 'sweep')
    assert groups['p'] == ('Profiles', 'profile')


@pytest.mark.parametrize('baseline', [
    {'encoding': 'base64'},                             # removed from the tool
    {'encoding': 'base32map', 'label_max_size': 11},    # too short for any data
    {'label_max_size': 64},
])
def test_invalid_baseline_rejected(baseline):
    with pytest.raises(ValueError):
        exfil_configs(baseline=dict({'domains': ['t.com']}, **baseline))


def test_shortest_usable_label_accepted():
    exfil_configs(baseline={'domains': ['t.com'], 'encoding': 'base32map', 'label_max_size': 12})


@pytest.mark.parametrize('sweep', [
    {'name': 'x', 'parameter': 'throtle', 'values': [1]},        # unknown parameter
    {'name': 's', 'parameter': 'throttle', 'value': [1, 2]},     # unknown key
    {'name': 's', 'parameter': 'throttle', 'values': []},
])
def test_invalid_sweep_rejected(sweep):
    with pytest.raises(ValueError):
        exfil_configs(sweeps=[sweep])


def test_valid_sweep_accepted():
    exfil_configs(sweeps=[{'name': 's', 'parameter': 'throttle', 'values': [1, 2]}])


def test_domain_count_sweep_takes_the_first_n_domains_of_its_pool():
    cfg = {'traffic': {'tunnel': {'tunneling_domains': ['x.org']}},   # replay-only: never a sweep pool
           'dnsexfiltrator': {'enabled': True, 'baseline': {'domains': ['a.com', 'b.net', 'c.org']},
                              'sweeps': [{'name': 'dom', 'parameter': 'domain_count', 'values': [1, 3]},
                                         {'name': 'pool', 'parameter': 'domain_count', 'values': [2],
                                          'domains': ['c.org', 'b.net', 'a.com']}]}}
    configs = {c['name']: c for c in main.get_dnsexfiltrator_configs(cfg)}
    assert configs['dom_domain_count_1']['domains'] == ['a.com']
    assert configs['dom_domain_count_3']['domains'] == ['a.com', 'b.net', 'c.org']
    assert configs['dom_domain_count_3']['_value'] == 3
    assert configs['pool_domain_count_2']['domains'] == ['c.org', 'b.net']
    too_many = dict(cfg['dnsexfiltrator'], sweeps=[{'name': 'x', 'parameter': 'domain_count', 'values': [4]}])
    with pytest.raises(ValueError):
        main.get_dnsexfiltrator_configs(dict(cfg, dnsexfiltrator=too_many))


@pytest.mark.parametrize('profiles', [[{'name': 'baseline'}], [{'name': 'p'}, {'name': 'p'}]])
def test_duplicate_configuration_names_rejected(profiles):
    with pytest.raises(ValueError):
        exfil_configs(profiles=profiles)


def test_distinct_profile_names_accepted():
    exfil_configs(profiles=[{'name': 'p'}, {'name': 'q'}])


def test_dnsexfiltrator_domains_are_routed_once_each():
    routed = main.validate_dnsexfil_domains([{'name': 'a', 'domains': ['Tunnel.com', 'other.net']},
                                             {'name': 'b', 'domains': ['other.net', 'third.org']}])
    assert routed == ['tunnel.com', 'other.net', 'third.org']


@pytest.mark.parametrize('domains', [[], ['sub.tunnel.com']])
def test_empty_or_non_registered_dnsexfiltrator_domains_rejected(domains):
    with pytest.raises(ValueError):
        main.validate_dnsexfil_domains([{'name': 'a', 'domains': domains}])


@pytest.mark.parametrize('domain', ['2.0.192.in-addr.arpa', '192.IN-ADDR.ARPA.', '1.0.ip6.arpa', 'tunnel.home.arpa'])
def test_dnsexfiltrator_domains_under_arpa_rejected(domain):
    with pytest.raises(ValueError, match='a: .*under .arpa'):
        main.validate_dnsexfil_domains([{'name': 'a', 'domains': ['tunnel.com', domain]}])


def test_expansion_factor_follows_the_encoding():
    assert main.config_expansion_factor({'encoding': 'base32map'}) == 4.8


# --- Config keys -------------------------------------------------------------------------------

def test_renamed_keys_rejected():
    with pytest.raises(ValueError):
        main.check_config_keys({'timing': {'duration': 60}})


def test_unknown_keys_reported():
    unknown = main.unknown_config_keys({'timing': {'wartime_duraton': 5, 'peacetime_duration': 1}, 'traffc': {},
                                        'traffic': {'wildcard': {'pcap': 'w'}, 'benign': {'pcap': 'b'}}})
    assert unknown == ['timing.wartime_duraton', 'traffc']


def test_obsolete_keys_ignored_with_a_warning():
    assert ('traffic', 'wildcard') in main.IGNORED_CONFIG_KEYS
    assert ('traffic', 'tunnel', 'tunnel_server_ip') in main.IGNORED_CONFIG_KEYS
    assert main.unknown_config_keys({'traffic': {'tunnel': {'tunnel_server_ip': '192.168.4.4'}}}) == []
    assert main.DNSEXFIL_SERVER_IP == '192.168.4.4'


def test_results_dir_comes_from_output_logdir():
    assert main.resolve_results_dir({'output': {'logdir': './results/'}}) == (main.PROJECT_ROOT / 'results').resolve()


def test_global_allowlist_parsing(tmp_path):
    (tmp_path / 'top.csv').write_text("1,Google.com\n2,example.org.\n# comment\n\n0.0.0.0 ads.example.net\nplain.de\n")
    assert ev.load_global_allowlist('top.csv', base_dir=str(tmp_path)) == \
        {'google.com', 'example.org', 'example.net', 'plain.de'}


def test_subdomain_case_setting():
    assert main.config_subdomain_case({}) == 'preserve'
    assert main.config_subdomain_case({'global': {'subdomain_case': 32}}) == '0x20'
    with pytest.raises(ValueError):
        main.config_subdomain_case({'global': {'subdomain_case': 'random'}})


def test_capture_pcaps_setting():
    assert main.unknown_config_keys({'output': {'logdir': 'results', 'capture_pcaps': True}}) == []
    assert (main.parse_capture_pcaps(None), main.parse_capture_pcaps(True)) == (False, True)
    for bad in ('yes', 1):
        with pytest.raises(ValueError):
            main.parse_capture_pcaps(bad)


def test_paxson_compressors_setting():
    assert main.config_paxson_compressors({}) == ('deflate', 'bzip2', 'ppmd')
    assert main.unknown_config_keys({'metrics': {'paxson': {'compressors': ['ppmd']}}}) == []
    for bad in (['gzip'], []):
        with pytest.raises(ValueError):
            main.config_paxson_compressors({'metrics': {'paxson': {'compressors': bad}}})


def test_rules_setting():
    rules = main.config_rules({})
    assert (rules.block_after, rules.mode, rules.alarm_on) == (3, 'off', ('non_dns_character',))
    # Unquoted "off" is the boolean false in YAML.
    assert main.config_rules({'rules': {'predetector': {'mode': False}}}).mode == 'off'
    custom = main.config_rules({'rules': {'block_after': 0, 'predetector': {
        'mode': 'Detector', 'alarm_on': ['high_entropy', 'long_domain']}}})
    assert (custom.block_after, custom.mode, custom.alarm_on) == (0, 'detector', ('high_entropy', 'long_domain'))
    assert main.unknown_config_keys({'rules': {'block_after': 1, 'predetector': {'mode': 'off', 'alarm_on': []}}}) == []
    assert main.unknown_config_keys({'rules': {'block_afer': 1}}) == ['rules.block_afer']


@pytest.mark.parametrize('rules', [
    {'block_after': -1}, {'block_after': 2.5}, {'block_after': True}, {'block_after': '3'},
    {'predetector': {'mode': 'on'}}, {'predetector': {'mode': True}},
    {'predetector': {'alarm_on': []}}, {'predetector': {'alarm_on': 'high_entropy'}},
    {'predetector': {'alarm_on': ['slow_domain']}}, {'predetector': {'alarm_on': ['malformed_pkt']}},
])
def test_invalid_rules_rejected(rules):
    with pytest.raises(ValueError):
        main.config_rules({'rules': rules})


def test_example_config_rules_are_valid():
    import yaml
    cfg = yaml.safe_load((main.PROJECT_ROOT / 'example_config.yaml').read_text())
    assert main.config_rules(cfg) == main.config_rules({})
    assert main.unknown_config_keys(cfg) == []


# --- Durations and windows ---------------------------------------------------------------------

def parse(value, **kwargs):
    try:
        return main.parse_duration(value, 'k', **kwargs)
    except ValueError:
        return 'error'


@pytest.mark.parametrize('value, seconds', [
    ('5h', 18000.0), ('20m', 1200.0), ('90s', 90.0), ('1h30m', 5400.0), ('1.5h', 5400.0),
    ('2 hours 15 min', 8100.0), ('20', 1200.0), (0.5, 30.0), ('720h', 2592000.0),
])
def test_duration_parsing(value, seconds):
    assert parse(value) == seconds


@pytest.mark.parametrize('value', [
    '5x', '', '5h foo', '-5m', 'until_finished', 0, True,
    # Values that would reach timers, JSON or the console as nan/inf, out of range or ambiguous.
    'nan', 'inf', '1e309', float('inf'), float('nan'), '\u0661\u0662', '\uff11\uff12m',
    '5h 5h', '0.0001s', '31 days', '1e5', '+5', 'x' * 70,
])
def test_invalid_durations_rejected(value):
    assert parse(value) == 'error'


def test_duration_options():
    assert parse('until finished', allow_until_finished=True) is None
    assert parse(0, allow_zero=True) == 0.0
    assert main.benign_window_duration({'timing': {'benign_only_duration': '30m'}}) == 1800.0


@pytest.mark.parametrize('value, expected', [
    ('unset', None), ('until_finished', None), ('Until finished', None), ('until-finished', None),
    (5, 300.0), ('0.5', 30.0), (0, 'error'), (-1, 'error'), ('soon', 'error'),
])
def test_wartime_duration(value, expected):
    try:
        got = main.config_wartime_duration({'timing': {'wartime_duration': value}} if value != 'unset' else {})
    except ValueError:
        got = 'error'
    assert got == expected


def test_replay_and_dnsexfiltrator_durations_split():
    assert main.config_window_duration({'timing': {'wartime_duration': 2}}, 'replay') == 120.0
    assert main.config_window_duration({'timing': {'wartime_duration': 2, 'dnsexfiltrator_duration': 'until_finished'}},
                                       'dnsexfiltrator') is None
    assert main.config_window_duration({'timing': {'replay_duration': 3}}, 'replay') == 180.0
    assert main.config_window_duration({'timing': {'replay_duration': 3}}, 'dnsexfiltrator') is None
    assert main.unknown_config_keys({'timing': {'replay_duration': 1, 'dnsexfiltrator_duration': 1}}) == []
    assert ev.format_duration(None) == 'until finished'


def test_window_plan():
    timing = {'timing': {'benign_only_duration': 10}}
    assert main.benign_window_duration(timing) == 600.0
    assert main.tunnel_windows_planned(timing) is False
    assert main.tunnel_windows_planned({**timing, 'dnsexfiltrator': {'enabled': True}}) is True
    assert main.tunnel_windows_planned({**timing, 'traffic': {'tunnel': {'replay': True}}}) is True
    assert main.benign_window_duration({}) == 0.0
    assert main.tunnel_windows_planned({}) is True


# --- Pcaps, rates and factors ------------------------------------------------------------------

@pytest.mark.parametrize('func, value', [
    *[(main.validate_pcap_name, v) for v in ('-K', '--help', '../x.pcap', '/etc/passwd', 'a\nb', '')],
    *[(main.parse_pps, v) for v in ('10; touch /tmp/x', -1, float('inf'), True)],
    *[(main.parse_expansion_factor, v) for v in (0, -1, 'x', float('nan'))],
])
def test_hostile_pcap_pps_and_factor_values_rejected(func, value):
    with pytest.raises(ValueError):
        func(value, 'k')


def test_pcap_names_and_rates_accepted():
    assert main.replay_path('a.pcap') == './a.pcap'
    assert main.validate_pcap_name('sub/a.pcap', 'k') == 'sub/a.pcap'
    assert main.parse_pps(0, 'k') is None


def replays(tunnel):
    return main.get_tunnel_replays({'traffic': {'tunnel': {'replay': True, **tunnel}}})


def test_several_tunnel_pcaps_get_one_window_each():
    got = replays({'pps': 50, 'expansion_factor': 2, 'pcaps': [
        {'pcap': 'iodine-NULL.pcap', 'tunneling_domains': ['GGY666.tk']},
        {'pcap': 'dnscat2.pcap', 'tunneling_domains': ['example.com'], 'name': 'dnscat2', 'pps': 100,
         'expansion_factor': 1.6}]})
    assert [(r['name'], r['pcap'], r['tunneling_domains'], r['pps'], r['expansion_factor']) for r in got] == [
        ('tunnel_replay_iodine-NULL', 'iodine-NULL.pcap', ['ggy666.tk'], 50, 2.0),
        ('dnscat2', 'dnscat2.pcap', ['example.com'], 100, 1.6)]


def test_single_tunnel_pcap_keeps_the_tunnel_replay_window():
    assert [r['name'] for r in replays({'pcap': 'iodine.pcap', 'tunneling_domains': ['example.com']})] == ['tunnel_replay']


def test_no_replay_without_traffic_tunnel_replay():
    assert main.get_tunnel_replays({'traffic': {'tunnel': {'pcaps': [{'pcap': 'a.pcap'}]}}}) == []


@pytest.mark.parametrize('tunnel', [
    {'pcap': 'a.pcap', 'tunneling_domains': ['a.com'], 'pcaps': [{'pcap': 'b.pcap', 'tunneling_domains': ['b.com']}]},
    {'pcaps': [{'pcap': 'a.pcap'}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['x.a.com']}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com'], 'speed': 1}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com']}, {'pcap': 'a.pcap', 'tunneling_domains': ['b.com']}]},
    {'pcaps': []},
])
def test_invalid_tunnel_replays_rejected(tunnel):
    with pytest.raises(ValueError):
        replays(tunnel)


def test_missing_pcaps_named_per_replay_window():
    cfg = {'traffic': {'pcap_path': '/nonexistent', 'tunnel': {
        'replay': True, 'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com']},
                                  {'pcap': 'b.pcap', 'tunneling_domains': ['b.com']}]}}}
    assert [label for label, _ in main.missing_pcaps(cfg)] == ['tunnel (tunnel_replay_a)', 'tunnel (tunnel_replay_b)']


# --- network model -----------------------------------------------------------------------------

def test_network_model_defaults():
    assert parse_network_model({}) == NetworkModel(
        shadow_cache=True, validate_live=True,
        flush_all_caches=True, cache_filter='per_detector')


def test_example_config_lists_every_network_model_key_with_its_default():
    cfg = main.load_config(main.PROJECT_ROOT / 'example_config.yaml')
    assert parse_network_model(cfg) == parse_network_model({})
    block = cfg['network_model']
    assert set(block) == {'shadow_cache', 'flush_all_caches'}
    assert set(block['shadow_cache']) == {'enabled', 'validate_live'}
    assert 'cache_filter' in cfg['detectors']


def test_no_cache_filter_without_a_shadow_cache():
    model = parse_network_model({'network_model': {'shadow_cache': {'enabled': False}},
                                 'detectors': {'cache_filter': 'all'}})
    assert model.effective_cache_filter == 'none'


@pytest.mark.parametrize('cfg', [
    {'network_model': []},
    {'network_model': {'remap': {}}},   # scripts/pcap_remap.py has its own options
    {'network_model': {'shadow_cache': {'validate_live': 1}}},
    {'network_model': {'flush_all_caches': 'no'}},
    {'detectors': {'cache_filter': 'paxson'}},
])
def test_invalid_network_model_rejected(cfg):
    with pytest.raises(ValueError):
        parse_network_model(cfg)


# --- command line ---

def test_config_file_from_the_command_line(tmp_path, capsys):
    assert main.CONFIG_PATH == main.PROJECT_ROOT / 'config.yaml'
    other = tmp_path / 'other.yaml'
    other.write_text('global: {name: other}')
    assert main.parse_arguments([str(other)]) == other
    with pytest.raises(SystemExit) as stop:
        main.parse_arguments([str(tmp_path / 'missing.yaml')])
    assert stop.value.code == 2 and 'config file not found' in capsys.readouterr().err


def test_config_file_defaults_to_config_yaml(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'CONFIG_PATH', tmp_path / 'config.yaml')
    (tmp_path / 'config.yaml').touch()
    assert main.parse_arguments([]) == tmp_path / 'config.yaml'
