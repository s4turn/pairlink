import 'dart:math';

import 'package:material_ui/material_ui.dart';

enum VerificationUse { sender, recipient, service }

typedef IdentityRecord = Map<String, dynamic>;

// Native status is a snapshot. A deadline crossed during the read requires one
// immediate recheck, then the next snapshot can ignore that past deadline.
Duration? verificationRefreshDelay(
  Iterable<int> deadlines,
  DateTime readAt,
  DateTime now,
) {
  final upcoming = deadlines.where(
    (s) => s * 1000 > readAt.millisecondsSinceEpoch,
  );
  if (upcoming.isEmpty) return null;
  return Duration(
    milliseconds: max(
      0,
      upcoming.reduce(min) * 1000 - now.millisecondsSinceEpoch,
    ),
  );
}

String _dateTime(BuildContext context, int seconds) {
  final date = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
  final local = MaterialLocalizations.of(context);
  return '${local.formatShortDate(date)} ${local.formatTimeOfDay(TimeOfDay.fromDateTime(date))}';
}

class VerificationPage extends StatelessWidget {
  const VerificationPage({
    super.key,
    required this.contacts,
    required this.outgoing,
    required this.incoming,
    required this.busy,
    required this.onRequest,
    required this.onAnswer,
    required this.onUse,
  });

  final List<IdentityRecord> contacts, outgoing, incoming;
  final bool busy;
  final Future<void> Function(Map<String, Object?>) onRequest, onAnswer;
  final void Function(IdentityRecord, VerificationUse) onUse;

  Future<void> _request(BuildContext context) async {
    final arguments = await showDialog<Map<String, Object?>>(
      context: context,
      builder: (_) => _RequestDialog(
        contacts: contacts.where((c) => c['provenance'] == 'physical').toList(),
      ),
    );
    if (arguments != null && context.mounted) await onRequest(arguments);
  }

  Future<void> _answer(BuildContext context, IdentityRecord request) async {
    final endpoint = await showDialog<String>(
      context: context,
      builder: (_) => _AnswerDialog(request: request),
    );
    if (endpoint != null && context.mounted) {
      await onAnswer({
        'id': request['id'],
        'requester': request['requester'],
        'organization': request['organization'],
        'service': request['service'],
        'expires': request['expires'],
        'endpoint': endpoint,
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context).textTheme;
    return ListView(
      padding: const EdgeInsets.fromLTRB(20, 18, 20, 28),
      children: [
        Text('Verify an identity', style: theme.headlineMedium),
        const SizedBox(height: 8),
        const Text(
          'Ask who operates a service before using its device ID. Your selected sources will see the organization and service you look up.',
        ),
        const SizedBox(height: 12),
        Align(
          alignment: Alignment.centerLeft,
          child: FilledButton.icon(
            onPressed: busy ? null : () => _request(context),
            icon: const Icon(Icons.search),
            label: const Text('New identity request'),
          ),
        ),
        if (incoming.isNotEmpty) ...[
          const SizedBox(height: 20),
          Text('People asking you', style: theme.titleLarge),
          for (final request in incoming)
            Card(
              child: ListTile(
                title: Text(
                  '${request['organization']} · ${request['service']}',
                ),
                subtitle: Text(
                  'Requested by ${request['name']}\n${request['requester']}',
                ),
                trailing: const Icon(Icons.chevron_right),
                onTap: busy ? null : () => _answer(context, request),
              ),
            ),
        ],
        if (outgoing.isNotEmpty) ...[
          const SizedBox(height: 20),
          Text('Your requests', style: theme.titleLarge),
          for (final record in outgoing) _result(context, record),
        ],
      ],
    );
  }

  Widget _result(BuildContext context, IdentityRecord record) {
    final witnesses = (record['witnesses'] as List).cast<Map>();
    final authority = record['policy'] == 'authority';
    final confirmed =
        record['status'] == 'confirmed' && record['endpoint'] != null;
    final status = switch (record['status']) {
      'pending' => 'Awaiting replies',
      'confirmed' =>
        authority
            ? 'Confirmed by your selected authority'
            : 'Confirmed by matching sources',
      'conflict' =>
        'Conflicting answers · verify independently before proceeding',
      'expired' => 'Expired · request a fresh check',
      _ => 'Unavailable',
    };
    final paired = contacts.any(
      (c) =>
          c['id'] == record['endpoint'] &&
          c['provenance'] != 'legacy_introduced',
    );
    return Card(
      child: ExpansionTile(
        key: ValueKey(record['id']),
        title: Text('${record['organization']} · ${record['service']}'),
        subtitle: Text(status),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
        expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            authority
                ? 'Trusted authority for this request'
                : 'Sources selected for this request',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          for (final witness in witnesses)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 6),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('${witness['name']} · ${witness['id']}'),
                  SelectableText(
                    witness['endpoint'] != null
                        ? 'Reported device ID\n${witness['endpoint']}'
                        : witness['valid_until'] != null
                        ? 'Answer expired'
                        : 'No answer yet',
                  ),
                  if (witness['valid_until'] case final int until
                      when witness['endpoint'] != null)
                    Text('Answer valid until ${_dateTime(context, until)}'),
                ],
              ),
            ),
          if (record['expires'] case final int seconds)
            Text('Request expires ${_dateTime(context, seconds)}'),
          if (confirmed) ...[
            const Divider(),
            SelectableText('Confirmed device ID\n${record['endpoint']}'),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                if (paired)
                  FilledButton(
                    onPressed: busy
                        ? null
                        : () => onUse(record, VerificationUse.service),
                    child: const Text('Open paired service'),
                  ),
                if (!paired) ...[
                  OutlinedButton(
                    onPressed: busy
                        ? null
                        : () => onUse(record, VerificationUse.recipient),
                    child: const Text('Use as recipient'),
                  ),
                  OutlinedButton(
                    onPressed: busy
                        ? null
                        : () => onUse(record, VerificationUse.sender),
                    child: const Text('Use as sender'),
                  ),
                ],
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _RequestDialog extends StatefulWidget {
  const _RequestDialog({required this.contacts});
  final List<IdentityRecord> contacts;

  @override
  State<_RequestDialog> createState() => _RequestDialogState();
}

class _RequestDialogState extends State<_RequestDialog> {
  String organization = '', service = '';
  bool authority = false;
  final witnesses = <String>{};

  @override
  Widget build(BuildContext context) {
    final ready =
        organization.trim().isNotEmpty &&
        RegExp(r'^[a-zA-Z0-9._-]{1,64}$').hasMatch(service.trim()) &&
        (authority ? witnesses.length == 1 : witnesses.length >= 2);
    return AlertDialog(
      title: const Text('New identity request'),
      scrollable: true,
      content: SizedBox(
        width: 440,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              decoration: const InputDecoration(
                labelText: 'Organization',
                hintText: 'Official name and jurisdiction',
              ),
              onChanged: (v) => setState(() => organization = v),
            ),
            const SizedBox(height: 10),
            TextField(
              decoration: const InputDecoration(
                labelText: 'Service',
                hintText: 'Exact Pairlink service name',
              ),
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (v) => setState(() => service = v),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              children: [
                for (final option in [false, true])
                  ChoiceChip(
                    label: Text(
                      option ? 'One authority' : 'Independent contacts',
                    ),
                    selected: authority == option,
                    onSelected: (_) => setState(() {
                      if (authority != option) witnesses.clear();
                      authority = option;
                    }),
                  ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              authority
                  ? 'Choose one directly paired organization you trust to identify this service. Its answer alone can confirm the device ID.'
                  : 'Choose two to six directly paired sources under independent control. Two matching answers can confirm the ID. Any disagreement blocks its use.',
            ),
            for (final contact in widget.contacts)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(contact['name'] as String),
                subtitle: Text(contact['id'] as String),
                value: witnesses.contains(contact['id']),
                onChanged:
                    !authority &&
                        witnesses.length == 6 &&
                        !witnesses.contains(contact['id'])
                    ? null
                    : (v) => setState(() {
                        if (authority) witnesses.clear();
                        if (v == true) {
                          witnesses.add(contact['id'] as String);
                        } else {
                          witnesses.remove(contact['id']);
                        }
                      }),
              ),
            if (widget.contacts.length < (authority ? 1 : 2))
              const Padding(
                padding: EdgeInsets.only(top: 8),
                child: Text(
                  'Pair with more sources using the in-person QR exchange.',
                ),
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: !ready
              ? null
              : () => Navigator.pop(context, <String, Object?>{
                  'organization': organization.trim(),
                  'service': service.trim(),
                  'policy': authority ? 'authority' : 'crowd',
                  'witnesses': witnesses.toList(),
                }),
          child: Text(
            authority ? 'Ask this authority' : 'Ask selected sources',
          ),
        ),
      ],
    );
  }
}

class _AnswerDialog extends StatefulWidget {
  const _AnswerDialog({required this.request});
  final IdentityRecord request;

  @override
  State<_AnswerDialog> createState() => _AnswerDialogState();
}

class _AnswerDialogState extends State<_AnswerDialog> {
  String endpoint = '';
  bool verified = false;

  @override
  Widget build(BuildContext context) {
    final request = widget.request;
    return AlertDialog(
      title: Text('Answer ${request['name']}'),
      scrollable: true,
      content: SizedBox(
        width: 440,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              'Which device does ${request['organization']} authorize for the service “${request['service']}”?',
            ),
            Text('Requested by ${request['name']} · ${request['requester']}'),
            if (request['expires'] case final int seconds)
              Text('Request expires ${_dateTime(context, seconds)}'),
            const SizedBox(height: 12),
            TextField(
              decoration: const InputDecoration(
                labelText: 'Independently checked device ID',
              ),
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (v) => setState(() {
                endpoint = v.trim().toLowerCase();
                verified = false;
              }),
            ),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text(
                'I independently checked that this organization authorized this device for this service.',
              ),
              value: verified,
              onChanged: (v) => setState(() => verified = v == true),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: verified && RegExp(r'^[0-9a-f]{32}$').hasMatch(endpoint)
              ? () => Navigator.pop(context, endpoint)
              : null,
          child: const Text('Send my answer'),
        ),
      ],
    );
  }
}
