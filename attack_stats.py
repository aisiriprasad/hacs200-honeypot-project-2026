#!/usr/bin/env python3

"""Calculate honeypot attack statistics from four extraction CSVs."""

import csv
import sys
from pathlib import Path
from collections import Counter

HONEYPOTS = {
    'HP1': '128.8.238.120',
    'HP2': '128.8.238.64',
    'HP3': '128.8.238.167',
    'HP4': '128.8.238.183',
}

CONFIGURATIONS = {
    1: 'Control',
    2: 'Banner Only',
    3: 'No Banner + Nessus Footprint',
    4: 'Banner + Nessus Footprint',
    5: 'No Banner + Nessus Installed',
    6: 'Banner + Nessus Installed',
}


def normalize_configuration(value):
    """Convert configuration names or numbers to 1-6."""

    value = ' '.join(str(value or '').strip().lower().split())

    if value in ('1', '2', '3', '4', '5', '6'):
        return int(value)

    for number, name in CONFIGURATIONS.items():
        if value == name.lower():
            return number

    return None


def read_statistics(files):

    attack_counts = Counter()

    config_counts = {
        hp: Counter() for hp in HONEYPOTS
    }

    unknown_configs = Counter()

    for hp, path in files.items():

        print('Reading:', path)

        if not path.is_file():
            sys.exit('ERROR: File not found: {}'.format(path))

        with path.open('r', newline='', encoding='utf-8') as f:

            reader = csv.DictReader(f)

            if 'configuration' not in (reader.fieldnames or []):
                sys.exit(
                    'ERROR: Missing configuration column in {}'.format(path)
                )

            for row in reader:

                # Each row represents one recorded attack/session.
                attack_counts[hp] += 1

                configuration_value = row.get('configuration', '')

                configuration = normalize_configuration(
                    configuration_value
                )

                if configuration is not None:
                    config_counts[hp][configuration] += 1
                else:
                    unknown_configs[
                        (hp, str(configuration_value))
                    ] += 1

    return attack_counts, config_counts, unknown_configs


def print_ip_table(attack_counts):

    print('\n' + '=' * 50)
    print('TABLE 1: NUMBER OF ATTACKS PER HONEYPOT IP')
    print('=' * 50)

    print('{:<20} {:>20}'.format(
        'IP Address', 'Number of Attacks'
    ))

    print('-' * 42)

    for hp, ip in HONEYPOTS.items():
        print('{:<20} {:>20}'.format(
            ip, attack_counts[hp]
        ))

    print('-' * 42)

    print('{:<20} {:>20}'.format(
        'TOTAL', sum(attack_counts.values())
    ))


def print_configuration_table(config_counts):

    print('\n' + '=' * 95)
    print('TABLE 2: NUMBER OF ATTACKS PER HP CONFIGURATION')
    print('=' * 95)

    print('{:<36} {:>10} {:>8} {:>8} {:>8} {:>8}'.format(
        'HP Configuration',
        'Total',
        'HP1',
        'HP2',
        'HP3',
        'HP4'
    ))

    print('-' * 95)

    for number, name in CONFIGURATIONS.items():

        counts = [
            config_counts[hp][number]
            for hp in HONEYPOTS
        ]

        total = sum(counts)

        label = '{} ({})'.format(name, number)

        print('{:<36} {:>10} {:>8} {:>8} {:>8} {:>8}'.format(
            label,
            total,
            counts[0],
            counts[1],
            counts[2],
            counts[3]
        ))

    print('-' * 95)

    hp_totals = [
        sum(config_counts[hp].values())
        for hp in HONEYPOTS
    ]

    print('{:<36} {:>10} {:>8} {:>8} {:>8} {:>8}'.format(
        'TOTAL',
        sum(hp_totals),
        hp_totals[0],
        hp_totals[1],
        hp_totals[2],
        hp_totals[3]
    ))


def main():

    if len(sys.argv) != 5:
        sys.exit(
            'Usage: python3 attack_stats.py '
            'hp1mitm.csv hp2mitm.csv hp3mitm.csv hp4mitm.csv'
        )

    files = {
        'HP1': Path(sys.argv[1]),
        'HP2': Path(sys.argv[2]),
        'HP3': Path(sys.argv[3]),
        'HP4': Path(sys.argv[4]),
    }

    # Allow large JSON command fields in CSV records.
    csv.field_size_limit(100000000)

    attack_counts, config_counts, unknown_configs = (
        read_statistics(files)
    )

    print_ip_table(attack_counts)

    print_configuration_table(config_counts)

    print('\n' + '=' * 50)
    print('SUMMARY')
    print('=' * 50)

    print(
        'Total recorded attacks:',
        sum(attack_counts.values())
    )

    print(
        'Records with unknown configurations:',
        sum(unknown_configs.values())
    )

    if unknown_configs:

        print('\nWARNING: Unrecognized configurations:')

        for (hp, config), count in unknown_configs.items():
            print('{} | {!r} | {} attacks'.format(
                hp, config, count
            ))


if __name__ == '__main__':
    main()
