"""Shared filtering rules for metadata that appears in generated reports."""


def linked_metadata_for_entries(annotations, organizer_items, entries):
    """Keep only confirmed metadata linked to retained in-scope request records."""
    retained_ids = {
        entry.record_id for entry in entries
        if entry.is_in_scope and entry.record_id is not None
    }

    def linked_to_retained_record(item):
        return (
            item.relation_status == "linked"
            and item.linked_record_id in retained_ids
        )

    return (
        [item for item in annotations if linked_to_retained_record(item)],
        [item for item in organizer_items if linked_to_retained_record(item)],
    )
