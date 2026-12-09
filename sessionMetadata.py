#!/usr/bin/env python3
"""Extract session metadata and delete processed logs and MITM snapshots."""

import csv
import gzip
import os
import re
import time
from pathlib import Path

INPUT = Path('/root/MITM_data/incoming/gzipped')
OUTPUT = Path('/root/MITM_data/parsedFiles/session_metadata.csv')

RECORD_NAME = re.compile(
    r'hp\d+_hp\d+mitm_\d{8}_\d{6}_\d+\.log\.gz'
)

SNAPSHOT_NAME = re.compile(
    r'hp\d+_hp\d+mitm_mitm_\d{8}_\d{6}_\d+\.log\.gz'
)

CONFIGS = {
    'control': 1,
    'banner only': 2,
    'no banner + nessus footprint': 3,
    'banner + nessus footprint': 4,
    'no banner + nessus installed': 5,
    'banner + nessus installed': 6,
}

FIELDS = [
    'source_file',
    'container',
    'process',
    'configuration_number',
    'configuration_name',
    'record_started_at',
    'recycle_duration_ms',
    'mitm_started_at',
    'session_ended_at',
    'session_duration_seconds',
    'end_reason',
]


def parse_record(path):
    row = {field: '' for field in FIELDS}
    row['source_file'] = path.name

    connected = False
    next_config_number = False

    with gzip.open(
        path, 'rt', encoding='utf-8', errors='replace'
    ) as log:

        for raw_line in log:
            line = raw_line.strip()

            if not line:
                continue

            if next_config_number:
                if re.fullmatch(r'[1-6]', line):
                    row['configuration_number'] = line
                next_config_number = False

            if line.startswith('Session record started:'):
                row['record_started_at'] = line.split(':', 1)[1].strip()

            elif line.startswith('Container:'):
                row['container'] = line.split(':', 1)[1].strip()

            elif line.startswith('Process:'):
                row['process'] = line.split(':', 1)[1].strip()

            elif line.startswith('Selected configuration:'):
                row['configuration_name'] = (
                    line.split(':', 1)[1].strip()
                )

            elif line.startswith('Recycle time:'):
                match = re.search(r'(\d+)\s*ms', line)
                if match:
                    row['recycle_duration_ms'] = match.group(1)
                    next_config_number = True

            elif re.match(
                r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} - .* started for',
                line
            ):
                row['mitm_started_at'] = line.split(' - ', 1)[0]

            elif line == 'The Attacker has Connected':
                connected = True

            elif line.startswith('Session ended:'):
                row['end_reason'] = line.split(':', 1)[1].strip()

            elif line.startswith('Session end time:'):
                row['session_ended_at'] = line.split(':', 1)[1].strip()

            elif line.startswith('Session duration:'):
                match = re.search(r'([\d.]+)\s+seconds', line)
                if match:
                    row['session_duration_seconds'] = match.group(1)

    if not row['configuration_number']:
        name = ' '.join(
            row['configuration_name'].lower().split()
        )
        if name in CONFIGS:
            row['configuration_number'] = str(CONFIGS[name])

    required = [
        'container',
        'process',
        'configuration_number',
        'configuration_name',
        'record_started_at',
        'recycle_duration_ms',
        'session_ended_at',
        'session_duration_seconds',
        'end_reason',
    ]

    if not connected or any(not row[field] for field in required):
        return None

    return row


def load_existing_records():
    seen = set()

    if not OUTPUT.exists() or OUTPUT.stat().st_size == 0:
        return seen

    with OUTPUT.open('r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)

        if reader.fieldnames != FIELDS:
            raise ValueError('Existing CSV columns do not match.')

        for row in reader:
            if row['source_file']:
                seen.add(row['source_file'])

    return seen


def delete_file(path):
    try:
        path.unlink()
        return True
    except OSError as error:
        print(f'Could not delete {path.name}: {error}')
        return False


def main():
    if not INPUT.is_dir():
        print(f'Input directory not found: {INPUT}')
        return

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    seen = load_existing_records()
    new_csv = not OUTPUT.exists() or OUTPUT.stat().st_size == 0

    added = 0
    records_deleted = 0
    snapshots_deleted = 0
    incomplete = 0
    errors = 0

    with OUTPUT.open('a', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=FIELDS)

        if new_csv:
            writer.writeheader()
            csvfile.flush()
            os.fsync(csvfile.fileno())

        with os.scandir(INPUT) as entries:
            for entry in entries:
                if not entry.is_file(follow_symlinks=False):
                    continue

                path = Path(entry.path)

                # Delete MITM snapshots without parsing.
                if SNAPSHOT_NAME.fullmatch(entry.name):
                    try:
                        # Avoid files that may still be written.
                        if time.time() - entry.stat().st_mtime < 300:
                            continue

                        if delete_file(path):
                            snapshots_deleted += 1
                        else:
                            errors += 1
                    except OSError as error:
                        errors += 1
                        print(f'Error checking {entry.name}: {error}')
                    continue

                # Ignore any other file types.
                if not RECORD_NAME.fullmatch(entry.name):
                    continue

                # Previously saved session record.
                if entry.name in seen:
                    if delete_file(path):
                        records_deleted += 1
                    else:
                        errors += 1
                    continue

                try:
                    row = parse_record(path)

                    if row is None:
                        incomplete += 1
                        continue

                    # Append to CSV before deleting.
                    writer.writerow(row)
                    csvfile.flush()
                    os.fsync(csvfile.fileno())

                    seen.add(entry.name)
                    added += 1

                    if delete_file(path):
                        records_deleted += 1
                    else:
                        errors += 1

                except (OSError, EOFError, ValueError) as error:
                    errors += 1
                    print(f'Error processing {entry.name}: {error}')

    print(f'New sessions appended: {added}')
    print(f'Session records deleted: {records_deleted}')
    print(f'MITM snapshots deleted: {snapshots_deleted}')
    print(f'Incomplete session records retained: {incomplete}')
    print(f'Errors: {errors}')
    print(f'CSV: {OUTPUT}')


if __name__ == '__main__':
    main()
