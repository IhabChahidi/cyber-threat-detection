"""
Maps raw log data to the Elastic Common Schema (ECS).
"""
# log_parser/ecs_mapper.py
from .ecs_py import Base
import datetime
import re


def sanitize_command_line(command_line):
    """
    Sanitizes a command line string to remove characters that could be
    used for command injection. This is a basic sanitization.
    """
    if not command_line:
        return None
    # Remove characters like ;, |, &, $, (, ), `, etc.
    return re.sub(r'[;&|`$()]', '', command_line)


def create_ecs_event(
        data_dict, event_category, event_kind="event", event_provider=None):
    """
    Creates an ECS event from a dictionary, mapping common fields
    and placing unmapped fields under event.original.
    """
    ecs_event = Base()

    # Core ECS Fields: @timestamp, message, labels, tags
    # @timestamp - expecting 'timestamp' in ISO 8601 format in data_dict
    # If not provided, defaults to now.
    ecs_event.timestamp = data_dict.get(
        'timestamp', datetime.datetime.now(datetime.timezone.utc).isoformat())
    ecs_event.message = data_dict.get('message', 'N/A')

    # Event Categorization Fields
    ecs_event.add('event.kind', event_kind)
    ecs_event.add('event.category', event_category)
    ecs_event.add('event.action', data_dict.get('event_action', 'unknown'))
    if event_provider:
        ecs_event.add('event.provider', event_provider)

    # Original event log, if provided
    if 'original_log' in data_dict:
        ecs_event.add('event.original', data_dict.get('original_log'))

    # Host Information
    if 'host_hostname' in data_dict:
        ecs_event.add('host.hostname', data_dict.get('host_hostname'))

    # User Information
    if 'user_id' in data_dict:
        ecs_event.add('user.id', data_dict.get('user_id'))
    if 'user_name' in data_dict:
        ecs_event.add('user.name', data_dict.get('user_name'))

    # Source and Destination IPs
    if 'source_ip' in data_dict:
        ecs_event.add('source.ip', data_dict.get('source_ip'))
    if 'source_port' in data_dict:
        try:
            ecs_event.add('source.port', int(data_dict.get('source_port')))
        except (ValueError, TypeError):
            ecs_event.add('source.port', data_dict.get('source_port'))

    if 'destination_ip' in data_dict:
        ecs_event.add('destination.ip', data_dict.get('destination_ip'))
    if 'destination_port' in data_dict:
        try:
            ecs_event.add(
                'destination.port', int(data_dict.get('destination_port')))
        except (ValueError, TypeError):
            ecs_event.add(
                'destination.port', data_dict.get('destination_port'))

    # Process Information
    if 'process_pid' in data_dict:
        try:
            ecs_event.add('process.pid', int(data_dict.get('process_pid')))
        except (ValueError, TypeError):
            ecs_event.add('process.pid', data_dict.get('process_pid'))
    if 'process_name' in data_dict:
        ecs_event.add('process.name', data_dict.get('process_name'))
    if 'process_command_line' in data_dict:
        sanitized_cmd = sanitize_command_line(
            data_dict.get('process_command_line'))
        ecs_event.add('process.command_line', sanitized_cmd)
    if 'process_parent_pid' in data_dict:
        try:
            ecs_event.add(
                'process.parent.pid', int(data_dict.get('process_parent_pid')))
        except (ValueError, TypeError):
            ecs_event.add(
                'process.parent.pid', data_dict.get('process_parent_pid'))

    # Add other custom fields from data_dict under a specific namespace
    for key, value in data_dict.items():
        is_mapped = key in [
            'timestamp', 'message', 'event_action', 'host_hostname',
            'user_id', 'user_name', 'source_ip', 'source_port',
            'destination_ip', 'destination_port', 'process_pid',
            'process_name', 'process_command_line', 'process_parent_pid',
            'original_log']

        if not is_mapped and value is not None:
            if '.' not in key:
                ecs_event.add(f"event.original.{key}", value)

    return ecs_event.to_dict()
