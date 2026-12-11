import 'dart:async';
import 'dart:io';
import 'dart:math';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:printing/printing.dart';

import 'core.dart';
import 'pairing_print.dart';
import 'updates.dart';
import 'vault_lock.dart';
import 'verification.dart';

const _vault = FlutterSecureStorage(
  aOptions: AndroidOptions(
    keyCipherAlgorithm: KeyCipherAlgorithm.AES_GCM_NoPadding,
    resetOnError: false,
  ),
  iOptions: IOSOptions(
    accessibility: KeychainAccessibility.unlocked_this_device,
  ),
  mOptions: MacOsOptions(
    accessibility: KeychainAccessibility.unlocked_this_device,
    // Ad-hoc builds use a separate local Keychain item and vault.
    accountName: kReleaseMode
        ? 'org.pairlink.v1'
        : 'org.pairlink.development.v1',
    usesDataProtectionKeychain: kReleaseMode,
  ),
);
const _androidVault = MethodChannel('org.pairlink/vault');

Future<String?> _readSetting(String key) => Platform.isAndroid
    ? _androidVault.invokeMethod<String>('read', {'key': key})
    : _vault.read(key: key);

Future<void> _writeSetting(String key, String value) => Platform.isAndroid
    ? _androidVault.invokeMethod<void>('write', {'key': key, 'value': value})
    : _vault.write(key: key, value: value);

const _vaultKeyName = 'local-vault-key-v1';
const _relayKeyName = 'relay-address-v1';
const _paper = Color(0xfff3f6f1);
const _green = Color(0xff194f3e);
const _ink = Color(0xff132d26);

bool get _desktop => Platform.isLinux || Platform.isMacOS || Platform.isWindows;

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const PairlinkApp());
}

class PairlinkApp extends StatefulWidget {
  const PairlinkApp({super.key, this.openForTesting});

  final Future<CoreCall> Function()? openForTesting;

  @override
  State<PairlinkApp> createState() => _PairlinkAppState();
}

class _PairlinkAppState extends State<PairlinkApp> {
  Core? _core;
  late Future<(CoreCall, String)> _startup = _open();

  Future<(CoreCall, String)> _open() async {
    final startTest = widget.openForTesting;
    if (startTest != null) {
      return (await startTest(), 'http://localhost:3000');
    }
    final directory = await getApplicationSupportDirectory();
    await directory.create(recursive: true);
    final database = path.join(
      directory.path,
      Platform.isMacOS && !kReleaseMode
          ? 'pairlink-development.vault'
          : 'pairlink.vault',
    );
    return withVaultInitializationLock(database, () => _unlock(database));
  }

  Future<(CoreCall, String)> _unlock(String database) async {
    var key = await _readSetting(_vaultKeyName);
    if (key == null && Platform.isAndroid && await File(database).exists()) {
      // Preserve a vault created by an earlier Android pilot build.
      key = await _vault.read(key: _vaultKeyName);
      if (key != null) {
        final relay = await _vault.read(key: _relayKeyName);
        if (relay != null) await _writeSetting(_relayKeyName, relay);
        await _writeSetting(_vaultKeyName, key);
      }
    }
    if (key == null) {
      if (await File(database).exists()) {
        throw CoreException('The key for this device vault is unavailable.');
      }
      final random = Random.secure();
      key = List.generate(
        32,
        (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
      ).join();
      await _writeSetting(_vaultKeyName, key);
    }
    final relay = await _readSetting(_relayKeyName);
    final core = await Core.open(database, key);
    if (!mounted) {
      core.close();
      throw CoreException('Startup was cancelled.');
    }
    _core = core;
    return (core.call, relay ?? '');
  }

  @override
  void dispose() {
    _core?.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Pairlink',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: _green,
          brightness: Brightness.light,
        ),
        scaffoldBackgroundColor: _paper,
        fontFamily: 'sans-serif',
        useMaterial3: true,
        inputDecorationTheme: const InputDecorationTheme(
          border: OutlineInputBorder(),
        ),
        cardTheme: const CardThemeData(
          color: Colors.white,
          margin: EdgeInsets.zero,
          elevation: 0,
          shape: RoundedRectangleBorder(
            side: BorderSide(color: Color(0xffd8e2d9)),
            borderRadius: BorderRadius.all(Radius.circular(16)),
          ),
        ),
        appBarTheme: const AppBarTheme(
          backgroundColor: _paper,
          foregroundColor: _ink,
          scrolledUnderElevation: 0,
        ),
      ),
      home: FutureBuilder(
        future: _startup,
        builder: (context, snapshot) {
          if (snapshot.hasError) {
            return Scaffold(
              body: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(24),
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 480),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Text(
                          'Could not load Pairlink',
                          style: TextStyle(fontSize: 24),
                        ),
                        const SizedBox(height: 12),
                        Text(snapshot.error.toString()),
                        const SizedBox(height: 16),
                        FilledButton(
                          onPressed: () => setState(() => _startup = _open()),
                          child: const Text('Retry'),
                        ),
                        const Divider(height: 32),
                        const UpdateControls(),
                      ],
                    ),
                  ),
                ),
              ),
            );
          }
          final ready = snapshot.data;
          if (ready == null) {
            return const Scaffold(
              body: Center(child: CircularProgressIndicator()),
            );
          }
          return _Workspace(
            call: ready.$1,
            initialRelay: ready.$2,
            persistSettings: widget.openForTesting == null,
          );
        },
      ),
    );
  }
}

Map<String, dynamic> _record(Object? raw) =>
    Map<String, dynamic>.from(raw as Map);
List<Map<String, dynamic>> _rows(Object? raw) =>
    (raw as List).map(_record).toList();

enum _Section {
  contacts('Contacts', Icons.people_outline_rounded, Icons.people_rounded),
  pair('Pair', Icons.qr_code_2_outlined, Icons.qr_code_2_rounded),
  verify('Verify', Icons.fact_check_outlined, Icons.fact_check),
  introduce('Introduce', Icons.hub_outlined, Icons.hub),
  settings('Device', Icons.settings_outlined, Icons.settings_rounded);

  const _Section(this.title, this.icon, this.activeIcon);
  final String title;
  final IconData icon;
  final IconData activeIcon;
}

enum _PairStep { initial, offer, mailOffer, reply, finalCode, completed }

class _Workspace extends StatefulWidget {
  const _Workspace({
    required this.call,
    required this.initialRelay,
    required this.persistSettings,
  });
  final CoreCall call;
  final String initialRelay;
  final bool persistSettings;

  @override
  State<_Workspace> createState() => _WorkspaceState();
}

class _WorkspaceState extends State<_Workspace> {
  late String _relay = widget.initialRelay;
  Map<String, dynamic> _profile = {};
  List<Map<String, dynamic>> _contacts = [];
  List<Map<String, dynamic>> _introductions = [];
  List<IdentityRecord> _lookups = [], _questions = [];
  IdentityRecord? _senderLookup, _recipientLookup, _serviceLookup;
  Timer? _verificationExpiry;
  VerificationUse? _introFocus;
  List<Map<String, dynamic>> _resumable = [];
  List<Map<String, dynamic>> _messages = [];
  Map<String, dynamic> _gateway = {};
  _Section _section = _Section.contacts;
  _PairStep _pairStep = _PairStep.initial;
  String? _peer;
  String? _code;
  String? _notice;
  bool _error = false;
  bool _busy = true;
  bool _serviceMode = false;
  String? _serviceOutput;

  final _messageField = TextEditingController();
  final _deviceName = TextEditingController();
  late final _relayField = TextEditingController(text: _relay);
  final _serviceName = TextEditingController();
  final _serviceAddress = TextEditingController();
  final _servicePath = TextEditingController(text: '/');
  final _senderId = TextEditingController();
  final _senderName = TextEditingController();
  final _recipientName = TextEditingController();
  final _recipientId = TextEditingController();
  final _gatewayListen = TextEditingController(text: '127.0.0.1:7443');
  final _gatewayBackend = TextEditingController(text: '127.0.0.1:8080');
  final _gatewayService = TextEditingController();
  final Set<String> _routes = {};
  String? _introductionCode;

  @override
  void initState() {
    super.initState();
    _initialize();
  }

  Future<void> _initialize() async {
    try {
      await _reload();
      if (!mounted) return;
      _deviceName.text = _profile['name'] as String? ?? '';
    } catch (error) {
      _notice = error.toString();
      _error = true;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _verificationExpiry?.cancel();
    for (final input in [
      _messageField,
      _deviceName,
      _relayField,
      _serviceName,
      _serviceAddress,
      _servicePath,
      _senderId,
      _senderName,
      _recipientName,
      _recipientId,
      _gatewayListen,
      _gatewayBackend,
      _gatewayService,
    ]) {
      input.dispose();
    }
    super.dispose();
  }

  Future<void> _reload() async {
    final profile = _record(await widget.call('profile'));
    final contacts = _rows(await widget.call('contacts'));
    final introductions = _rows(await widget.call('introductions'));
    final verificationReadAt = DateTime.now();
    final verification = _record(await widget.call('verify_list'));
    final resumable = _rows(await widget.call('pair_resumable'));
    final gateway = _desktop && widget.persistSettings
        ? _record(await widget.call('gateway_status'))
        : <String, dynamic>{};
    final peer = _peer;
    final messages = peer == null
        ? <Map<String, dynamic>>[]
        : _rows(await widget.call('messages', {'peer': peer}));
    if (!mounted) return;
    setState(() {
      _profile = profile;
      _contacts = contacts;
      _introductions = introductions;
      _lookups = _rows(verification['outgoing']);
      _questions = _rows(verification['incoming']);
      _resumable = resumable;
      _messages = messages;
      _gateway = gateway;
    });
    _scheduleExpiry(verificationReadAt);
  }

  void _scheduleExpiry(DateTime readAt) {
    _verificationExpiry?.cancel();
    final deadlines = <int>[
      for (final r in _questions)
        if (r['expires'] is int) r['expires'] as int,
      for (final r in _lookups) ...[
        if (r['expires'] is int) r['expires'] as int,
        for (final w in r['witnesses'] as List)
          if (w['valid_until'] is int) w['valid_until'] as int,
      ],
    ];
    final delay = verificationRefreshDelay(deadlines, readAt, DateTime.now());
    if (delay != null) _verificationExpiry = Timer(delay, _refreshExpiry);
  }

  Future<void> _refreshExpiry() async {
    if (_busy) {
      _verificationExpiry = Timer(const Duration(seconds: 1), _refreshExpiry);
      return;
    }
    try {
      final verificationReadAt = DateTime.now();
      final data = _record(await widget.call('verify_list'));
      if (!mounted) return;
      setState(() {
        _lookups = _rows(data['outgoing']);
        _questions = _rows(data['incoming']);
      });
      _scheduleExpiry(verificationReadAt);
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _lookups = [];
        _questions = [];
        _notice = error.toString();
        _error = true;
      });
    }
  }

  Future<void> _run(
    Future<void> Function() action, {
    bool reload = true,
    bool refreshOnError = false,
  }) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _notice = null;
      _error = false;
    });
    try {
      await action();
      if (reload) await _reload();
    } catch (error) {
      if (refreshOnError) {
        // Re-read evidence if the core rejected a recently changed lookup.
        try {
          await _reload();
        } catch (_) {
          if (mounted) setState(() => _lookups = []);
        }
      }
      _notice = error.toString();
      _error = true;
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _configuredRelay() {
    if (_relay.isEmpty) {
      throw CoreException('Set a mailbox address under Device.');
    }
    return _relay;
  }

  Future<void> _sync() => _run(() async {
    final result = _record(
      await widget.call('sync', {'relay': _configuredRelay()}),
    );
    _notice = 'Mailbox refreshed. Received ${result['received'] ?? 0}.';
  });

  Future<String?> _readCode(String title) {
    return Navigator.of(context)
        .push(MaterialPageRoute(builder: (_) => _CodeInput(title: title)));
  }

  Future<void> _consumePairCode(
    String operation,
    String title,
    _PairStep next,
  ) async {
    final code = await _readCode(title);
    if (code == null || !mounted) return;
    await _run(() async {
      final arguments = <String, Object?>{'code': code};
      if (operation == 'pair_reply_mail') {
        arguments['relay'] = _configuredRelay();
      }
      final result = _record(await widget.call(operation, arguments));
      _code = result['code'] as String?;
      _pairStep = result['stage'] == 'reply' ? _PairStep.reply : next;
      if (operation == 'pair_reply_mail') {
        _notice = (result['carrier_accepted'] as int? ?? 0) > 0
            ? 'Reply accepted by the mailbox. Refresh both devices to finish.'
            : 'Reply queued on this device. Refresh to retry.';
      } else {
        _notice = '${result['peer_name'] ?? 'Peer'}';
      }
    });
  }

  Future<void> _createOffer({bool byMailbox = false}) => _run(() async {
    if (byMailbox) _configuredRelay();
    final result = _record(
      await widget.call('pair_start', {'mail': byMailbox}),
    );
    _code = result['code'] as String;
    _pairStep = byMailbox ? _PairStep.mailOffer : _PairStep.offer;
  });

  Future<void> _printPairingCode(String code, String instruction) =>
      _run(() async {
        if (!(await Printing.info()).canPrint) {
          throw CoreException('Printing is unavailable on this device.');
        }
        try {
          await Printing.layoutPdf(
            name: 'Pairlink pairing code',
            onLayout: (format) =>
                buildPairingPrintPage(format, code, instruction),
          );
        } catch (_) {
          throw CoreException('Could not print the pairing code.');
        }
      }, reload: false);

  Future<void> _select(String id) => _run(() async {
    if (_serviceLookup != null) _serviceName.clear();
    _serviceLookup = null;
    _peer = id;
    _serviceMode = false;
    _serviceOutput = null;
    _messageField.clear();
  });

  Future<void> _send() => _run(() async {
    final text = _messageField.text.trim();
    if (text.isEmpty || _peer == null) return;
    await widget.call('send', {
      'peer': _peer,
      'text': text,
      'relay': _configuredRelay(),
    });
    _messageField.clear();
  });

  Future<void> _getService() => _run(
    () async {
      final arguments = {
        ..._lookupArguments(_serviceLookup),
        'peer': _peer,
        'service': _serviceName.text.trim(),
        'address': _serviceAddress.text.trim(),
        'path': _servicePath.text.trim(),
      };
      final result = _record(await widget.call('service_get', arguments));
      _serviceOutput = 'HTTP ${result['status']}\n${result['body']}';
    },
    reload: false,
    refreshOnError: _serviceLookup != null,
  );

  Future<void> _serviceAccess(bool grant) => _run(() async {
    final service = _serviceName.text.trim();
    if (service.isEmpty) throw CoreException('Enter the service name.');
    await widget.call(grant ? 'service_grant' : 'service_revoke', {
      'peer': _peer,
      'service': service,
    });
    _notice = grant ? 'Service access granted.' : 'Service access revoked.';
  }, reload: false);

  Future<void> _forgetContact(Map<String, dynamic> contact) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) {
        return AlertDialog(
          title: const Text('Forget contact?'),
          content: const Text(
            'This removes the local pairing and any service access you granted to this device. Pair again to reconnect.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Forget contact'),
            ),
          ],
        );
      },
    );
    if (confirmed != true || !mounted) return;
    await _run(() async {
      await widget.call('revoke', {'peer': contact['id']});
      _peer = null;
      _messages = [];
      _notice = 'Contact forgotten.';
    });
  }

  Future<void> _saveDevice() => _run(() async {
    final origins = _relayField.text.trim();
    final settings = origins.isEmpty ? <String>[] : origins.split(',');
    if (settings.length > 3) {
      throw CoreException('Use up to three mailbox addresses.');
    }
    final normalized = settings
        .map((item) {
          final value = item.trim();
          final uri = Uri.tryParse(
            value.contains('://') ? value : 'http://$value',
          );
          if (uri == null ||
              uri.scheme != 'http' ||
              uri.host.isEmpty ||
              uri.userInfo.isNotEmpty ||
              uri.hasQuery ||
              uri.hasFragment ||
              (uri.path.isNotEmpty && uri.path != '/')) {
            throw CoreException(
              'Enter HTTP mailbox addresses, separated by commas.',
            );
          }
          return uri.origin;
        })
        .toSet()
        .join(',');
    final relay = normalized;
    await widget.call('profile_set', {'name': _deviceName.text.trim()});
    if (widget.persistSettings) {
      await _writeSetting(_relayKeyName, relay);
    }
    _relay = relay;
    _notice = 'Device settings saved.';
  });

  Map<String, Object?> _lookupArguments(IdentityRecord? lookup) => {
    if (lookup != null) ...{
      'verification': lookup['id'],
      'organization': lookup['organization'],
      'service': lookup['service'],
    },
  };

  bool _lookupReady(IdentityRecord? lookup) =>
      lookup == null ||
      _lookups.any(
        (r) =>
            r['id'] == lookup['id'] &&
            r['organization'] == lookup['organization'] &&
            r['service'] == lookup['service'] &&
            r['status'] == 'confirmed' &&
            r['endpoint'] == lookup['endpoint'],
      );

  void _useLookup(IdentityRecord record, VerificationUse use) {
    if (!_lookupReady(record)) return;
    final endpoint = record['endpoint'] as String;
    if (use == VerificationUse.service) {
      _run(() async {
        if (_peer != endpoint) {
          _messageField.clear();
          _messages = [];
        }
        _peer = endpoint;
        _serviceMode = true;
        _serviceOutput = null;
        _serviceAddress.clear();
        _servicePath.text = '/';
        _serviceName.text = record['service'] as String;
        _serviceLookup = record;
        _section = _Section.contacts;
      });
      return;
    }
    setState(() {
      _introductionCode = null;
      _notice = null;
      _introFocus = use;
      if (use == VerificationUse.sender) {
        _senderId.text = endpoint;
        _senderName.text = record['organization'] as String;
        _senderLookup = record;
      } else {
        _recipientId.text = endpoint;
        _recipientName.text = record['organization'] as String;
        _recipientLookup = record;
      }
      _section = _Section.introduce;
    });
  }

  Widget _lookupScope(IdentityRecord lookup, VoidCallback clear) {
    final current = _lookups.where((r) => r['id'] == lookup['id']).firstOrNull;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '${lookup['organization']} · ${lookup['service']}',
          style: Theme.of(context).textTheme.titleMedium,
        ),
        Text(
          _lookupReady(lookup)
              ? 'Using the confirmed identity for this service.'
              : 'Identity check ${current?['status'] ?? 'unavailable'}. A confirmed result is required to continue.',
        ),
        TextButton(
          onPressed: _busy ? null : () => setState(clear),
          child: const Text('Clear verified identity'),
        ),
      ],
    );
  }

  Future<void> _invite() => _run(() async {
    final result = _record(
      await widget.call('intro_invite', {
        ..._lookupArguments(_senderLookup),
        'sender': _senderId.text.trim(),
        'name': _senderName.text.trim(),
        'routes': _routes.toList(),
      }),
    );
    _introductionCode = result['code'] as String;
    _notice = 'Share this invitation with the sender.';
  }, refreshOnError: _senderLookup != null);

  Future<void> _startIntroduction() async {
    final lookup = _recipientLookup;
    final name = _recipientName.text.trim();
    final recipient = _recipientId.text.trim().toLowerCase();
    if (name.isEmpty || !RegExp(r'^[0-9a-f]{32}$').hasMatch(recipient)) {
      setState(() {
        _notice =
            'Enter the recipient’s name and independently verified device ID.';
        _error = true;
      });
      return;
    }
    final code = await _readCode('Import an introduction invitation');
    if (code == null || !mounted) return;
    await _run(() async {
      final preview = _record(
        await widget.call('intro_preview', {
          ..._lookupArguments(lookup),
          'code': code,
          'recipient': recipient,
        }),
      );
      final routes = _rows(preview['routes']);
      if (!mounted) return;
      final approved = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text('Introduce me to $name'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (lookup != null) Text('Service ${lookup['service']}'),
                SelectableText(recipient),
                const SizedBox(height: 12),
                const Text(
                  'Confirm these are four independently controlled contacts you trust to identify the recipient.',
                ),
                for (final route in routes)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(route['name'] as String),
                    subtitle: SelectableText(route['id'] as String),
                  ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Approve four introducers'),
            ),
          ],
        ),
      );
      if (approved != true || !mounted) return;
      final result = _record(
        await widget.call('intro_start', {
          ..._lookupArguments(lookup),
          'code': code,
          'recipient': recipient,
          'name': name,
          'routes': [for (final route in routes) route['id']],
          'relay': _configuredRelay(),
        }),
      );
      if (result['waiting_for_peer'] == true) {
        _notice = 'An introduction is already in progress. Refresh both devices to finish.';
      } else {
        final accepted = result['carrier_accepted'] as int? ?? 0;
        final pending = result['queued'] as int? ?? 0;
        _notice =
            'Mailbox accepted $accepted introduction packets. Queued on this device: $pending.';
      }
    }, refreshOnError: lookup != null);
  }

  void _go(_Section section) => setState(() {
    _section = section;
    _notice = null;
    _error = false;
  });

  Widget _navigationIcon(_Section section, IconData icon) {
    if (section == _Section.verify && _questions.isNotEmpty) {
      return Badge.count(count: _questions.length, child: Icon(icon));
    }
    return Icon(icon);
  }

  @override
  Widget build(BuildContext context) {
    final destination = _section.index;
    final pages = <_Section, Widget Function()>{
      _Section.contacts: _contactsPage,
      _Section.pair: _pairPage,
      _Section.verify: () => VerificationPage(
        contacts: _contacts,
        outgoing: _lookups,
        incoming: _questions,
        busy: _busy,
        onRequest: (args) => _run(() async {
          await widget.call('verify_start', {
            ...args,
            'relay': _configuredRelay(),
          });
          _notice = 'Request queued. Refresh the mailbox for replies.';
        }),
        onAnswer: (args) => _run(() async {
          await widget.call('verify_answer', {
            ...args,
            'relay': _configuredRelay(),
          });
          _notice = 'Your answer was queued for delivery.';
        }),
        onUse: _useLookup,
      ),
      _Section.introduce: _introducePage,
      _Section.settings: _settingsPage,
    };
    return LayoutBuilder(
      builder: (context, constraints) {
        final wide = constraints.maxWidth >= 820;
        final main = Column(
          children: [
            if (_busy) const LinearProgressIndicator(minHeight: 2),
            if (_notice case final notice?)
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 0),
                child: Material(
                  color: _error
                      ? Theme.of(context).colorScheme.errorContainer
                      : const Color(0xffdfede2),
                  borderRadius: BorderRadius.circular(8),
                  child: ListTile(
                    leading: Icon(
                      _error ? Icons.error_outline : Icons.info_outline,
                    ),
                    title: Text(notice),
                    subtitle: _error ? null : null,
                    trailing: IconButton(
                      tooltip: 'Dismiss',
                      onPressed: () => setState(() => _notice = null),
                      icon: const Icon(Icons.close),
                    ),
                  ),
                ),
              ),
            Expanded(
              child: Align(
                alignment: Alignment.topCenter,
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 1080),
                  child: pages[_section]!(),
                ),
              ),
            ),
          ],
        );
        return Scaffold(
          appBar: AppBar(
            titleSpacing: 20,
            title: const Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.link, size: 27, color: _green),
                SizedBox(width: 8),
                Text(
                  'Pairlink',
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    letterSpacing: -0.7,
                  ),
                ),
              ],
            ),
            actions: [
              Padding(
                padding: const EdgeInsets.only(right: 10),
                child: IconButton(
                  onPressed: _busy ? null : _sync,
                  tooltip: 'Refresh mailbox',
                  icon: const Icon(Icons.sync_rounded),
                ),
              ),
            ],
          ),
          bottomNavigationBar: wide
              ? null
              : NavigationBar(
                  selectedIndex: destination,
                  onDestinationSelected: (index) => _go(_Section.values[index]),
                  destinations: _Section.values
                      .map(
                        (entry) => NavigationDestination(
                          icon: _navigationIcon(entry, entry.icon),
                          selectedIcon: _navigationIcon(
                            entry,
                            entry.activeIcon,
                          ),
                          label: entry.title,
                        ),
                      )
                      .toList(),
                ),
          body: SafeArea(
            top: false,
            child: wide
                ? Row(
                    children: [
                      NavigationRail(
                        extended: true,
                        minExtendedWidth: 172,
                        backgroundColor: const Color(0xffeaf0e9),
                        selectedIndex: destination,
                        onDestinationSelected: (index) =>
                            _go(_Section.values[index]),
                        destinations: _Section.values
                            .map(
                              (entry) => NavigationRailDestination(
                                icon: _navigationIcon(entry, entry.icon),
                                selectedIcon: _navigationIcon(
                                  entry,
                                  entry.activeIcon,
                                ),
                                label: Text(entry.title),
                              ),
                            )
                            .toList(),
                      ),
                      const VerticalDivider(width: 1),
                      Expanded(child: main),
                    ],
                  )
                : main,
          ),
        );
      },
    );
  }

  Widget _title(String title, [String? subtitle]) => Padding(
    padding: const EdgeInsets.only(bottom: 20),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: Theme.of(context).textTheme.headlineMedium?.copyWith(
            color: _ink,
            fontWeight: FontWeight.w700,
            letterSpacing: -0.7,
          ),
        ),
        if (subtitle != null) ...[
          const SizedBox(height: 6),
          Text(subtitle, style: Theme.of(context).textTheme.bodyMedium),
        ],
      ],
    ),
  );

  Widget _scroll(List<Widget> children) => ListView(
    padding: const EdgeInsets.fromLTRB(20, 18, 20, 28),
    children: children,
  );

  Widget _panel(List<Widget> children) => Card(
    child: Padding(
      padding: const EdgeInsets.all(18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: children,
      ),
    ),
  );

  Widget _field(
    TextEditingController controller,
    String label, {
    String? hint,
    bool readOnly = false,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      controller: controller,
      readOnly: readOnly,
      autocorrect: false,
      decoration: InputDecoration(labelText: label, hintText: hint),
    ),
  );

  Widget _contactsPage() {
    final selected = _contacts.where((item) => item['id'] == _peer).firstOrNull;
    if (selected != null) return _conversation(selected);
    return _scroll([
      _title('Contacts'),
      if (_contacts.isEmpty)
        _panel([
          const Text(
            'Add someone you know',
            style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 6),
          const Text(
            'Meet in person to exchange QR codes, or ask common contacts to introduce you.',
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 10,
            runSpacing: 8,
            children: [
              FilledButton.icon(
                onPressed: () => _go(_Section.pair),
                icon: const Icon(Icons.qr_code),
                label: const Text('Pair in person'),
              ),
              OutlinedButton.icon(
                onPressed: () => _go(_Section.introduce),
                icon: const Icon(Icons.hub_outlined),
                label: const Text('Get introduced'),
              ),
            ],
          ),
        ]),
      for (final item in _contacts)
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: Card(
            child: ListTile(
              leading: const CircleAvatar(child: Icon(Icons.person_outline)),
              title: Text(item['name'] as String? ?? 'Unnamed contact'),
              subtitle: Text(_provenance(item['provenance'])),
              trailing: const Icon(Icons.chevron_right),
              onTap: _busy ? null : () => _select(item['id'] as String),
            ),
          ),
        ),
      if (_contacts.isNotEmpty)
        Align(
          alignment: Alignment.centerLeft,
          child: OutlinedButton.icon(
            onPressed: () => _go(_Section.pair),
            icon: const Icon(Icons.qr_code),
            label: const Text('Pair in person'),
          ),
        ),
    ]);
  }

  String _provenance(Object? raw) => switch (raw) {
    'direct' || 'physical' || 'qr' => 'Paired in person',
    'single_scan' => 'Paired by private scan',
    'legacy_introduced' => 'New introduction required',
    'introduced' || 'introduction' => 'Introduced',
    String value when value.isNotEmpty => value,
    _ => 'Paired contact',
  };

  Widget _conversation(Map<String, dynamic> contact) => _scroll([
    Align(
      alignment: Alignment.centerLeft,
      child: TextButton.icon(
        onPressed: _busy ? null : () => setState(() => _peer = null),
        icon: const Icon(Icons.arrow_back),
        label: const Text('All contacts'),
      ),
    ),
    _title(
      contact['name'] as String? ?? 'Contact',
      "${_provenance(contact['provenance'])} · ${contact['id']}",
    ),
    Align(
      alignment: Alignment.centerLeft,
      child: SegmentedButton<bool>(
        segments: const [
          ButtonSegment(
            value: false,
            label: Text('Messages'),
            icon: Icon(Icons.chat_bubble_outline),
          ),
          ButtonSegment(
            value: true,
            label: Text('Services'),
            icon: Icon(Icons.dns_outlined),
          ),
        ],
        selected: {_serviceMode},
        onSelectionChanged: _busy
            ? null
            : (selected) => setState(() => _serviceMode = selected.first),
      ),
    ),
    const SizedBox(height: 16),
    if (contact['provenance'] == 'legacy_introduced') ...[
      const Text(
        'This earlier introduction needs a fresh identity check. Forget the contact, then pair again or use a new invitation with their independently verified device ID.',
      ),
      for (final message in _messages) _messageBubble(message),
    ] else if (_serviceMode) ...[
      _panel([
        if (_serviceLookup case final lookup?)
          _lookupScope(lookup, () {
            _serviceLookup = null;
            _serviceName.clear();
            _serviceOutput = null;
          }),
        _field(
          _serviceName,
          'Service name',
          hint: 'Name provided by this contact',
          readOnly: _serviceLookup != null,
        ),
        _field(_serviceAddress, 'Server address', hint: 'host:port'),
        _field(_servicePath, 'Request path', hint: '/'),
        FilledButton(
          onPressed: _busy || !_lookupReady(_serviceLookup)
              ? null
              : _getService,
          child: const Text('Connect with shared key'),
        ),
        if (_serviceOutput case final output?) ...[
          const SizedBox(height: 16),
          SelectableText(
            output,
            style: const TextStyle(fontFamily: 'monospace'),
          ),
        ],
      ]),
      if (_serviceLookup == null) ...[
        const SizedBox(height: 14),
        _panel([
          const Text(
            'Manage access to your service',
            style: TextStyle(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          const Text(
            'Use the service name above to manage this device’s access on your gateway.',
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              OutlinedButton(
                onPressed: _busy ? null : () => _serviceAccess(true),
                child: const Text('Grant access'),
              ),
              OutlinedButton(
                onPressed: _busy ? null : () => _serviceAccess(false),
                child: const Text('Revoke access'),
              ),
            ],
          ),
        ]),
      ],
    ] else ...[
      if (_messages.isEmpty)
        const Padding(
          padding: EdgeInsets.only(bottom: 12),
          child: Text('No messages yet.'),
        ),
      for (final message in _messages) _messageBubble(message),
      _panel([
        TextField(
          controller: _messageField,
          minLines: 2,
          maxLines: 5,
          maxLength: 4096,
          decoration: const InputDecoration(labelText: 'Message'),
        ),
        FilledButton.icon(
          onPressed: _busy ? null : _send,
          icon: const Icon(Icons.send_outlined),
          label: const Text('Send message'),
        ),
      ]),
    ],
    const SizedBox(height: 12),
    Align(
      alignment: Alignment.centerLeft,
      child: TextButton(
        onPressed: _busy ? null : () => _forgetContact(contact),
        child: const Text('Forget contact'),
      ),
    ),
  ]);

  Widget _messageBubble(Map<String, dynamic> message) {
    final outgoing = message['outgoing'] == true;
    final state = switch (message['status']) {
      'carrier_accepted' || 'accepted' || 'sent' => 'Accepted by mailbox',
      'acknowledged' || 'delivered' => 'Acknowledged by recipient',
      'queued' => 'Queued on this device',
      'expired' => 'Expired without a delivery receipt',
      'cancelled' => 'Cancelled when the contact was forgotten',
      'delivery_unconfirmed' =>
        'Contact forgotten before delivery was confirmed',
      'delivery_unknown' =>
        'Earlier build: delivery unconfirmed. Resend if needed.',
      _ => '',
    };
    return Align(
      alignment: outgoing ? Alignment.centerRight : Alignment.centerLeft,
      child: Container(
        constraints: const BoxConstraints(maxWidth: 560),
        margin: const EdgeInsets.only(bottom: 10),
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: outgoing ? const Color(0xffdcebdd) : Colors.white,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SelectableText(message['text'] as String? ?? ''),
            if (outgoing && state.isNotEmpty)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                  state,
                  style: Theme.of(context).textTheme.labelSmall,
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _pairPage() {
    final code = _code;
    final instruction = switch (_pairStep) {
      _PairStep.offer => 'Have the other device scan this code.',
      _PairStep.mailOffer => 'Have the other device scan this private code using its mailbox option.',
      _PairStep.reply => 'Have the first device scan this reply.',
      _PairStep.finalCode => 'Have the other device scan this confirmation.',
      _ => '',
    };
    return _scroll([
      _title(
        'Pair in person',
        'Keep each pairing code visible only to the other device.',
      ),
      if (_pairStep == _PairStep.initial || _pairStep == _PairStep.completed)
        _panel([
          if (_pairStep == _PairStep.completed)
            const Padding(
              padding: EdgeInsets.only(bottom: 14),
              child: Text(
                'Pairing step complete. Check Contacts or refresh the mailbox.',
              ),
            ),
          for (final item in _resumable)
            OutlinedButton(
              onPressed: _busy
                  ? null
                  : () => _run(() async {
                      final result = _record(
                        await widget.call('pair_resume', {
                          if (item['peer'] != null)
                            'peer': item['peer']
                          else
                            'session': item['session'],
                        }),
                      );
                      _code = result['code'] as String;
                      _pairStep = switch (result['stage']) {
                        'reply' => _PairStep.reply,
                        'offer' => _PairStep.offer,
                        'mail_offer' => _PairStep.mailOffer,
                        _ => _PairStep.finalCode,
                      };
                    }),
              child: Text(switch (item['stage']) {
                'offer' || 'mail_offer' => 'Resume pairing offer',
                'reply' => 'Show reply for ${item['peer_name']}',
                _ => 'Show confirmation for ${item['peer_name']}',
              }),
            ),
          FilledButton.icon(
            onPressed: _busy ? null : _createOffer,
            icon: const Icon(Icons.qr_code_2),
            label: const Text('Show a new pairing code'),
          ),
          const SizedBox(height: 8),
          OutlinedButton.icon(
            onPressed: _busy
                ? null
                : () => _consumePairCode(
                    'pair_reply',
                    'Scan the other device’s offer',
                    _PairStep.reply,
                  ),
            icon: const Icon(Icons.qr_code_scanner),
            label: const Text('Scan the other device’s code'),
          ),
          const SizedBox(height: 8),
          TextButton(
            onPressed: _busy
                ? null
                : () => _consumePairCode(
                    'pair_reply_mail',
                    'Scan the camera-less device’s offer',
                    _PairStep.completed,
                  ),
            child: const Text('Pair with a camera-less device by mailbox'),
          ),
          TextButton(
            onPressed: _busy ? null : () => _createOffer(byMailbox: true),
            child: const Text('Show a one-scan offer for this device'),
          ),
        ])
      else
        _panel([
          Text(
            instruction,
            style: const TextStyle(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 12),
          if (code != null) _qr(code),
          const SizedBox(height: 12),
          if (_pairStep == _PairStep.offer)
            FilledButton(
              onPressed: _busy
                  ? null
                  : () => _consumePairCode(
                      'pair_finish',
                      'Scan their reply',
                      _PairStep.finalCode,
                    ),
              child: const Text('Scan the reply'),
            ),
          if (_pairStep == _PairStep.mailOffer)
            FilledButton(
              onPressed: _busy ? null : _sync,
              child: const Text('Check for a mailbox reply'),
            ),
          if (_pairStep == _PairStep.reply)
            FilledButton(
              onPressed: _busy
                  ? null
                  : () => _consumePairCode(
                      'pair_confirm',
                      'Scan their confirmation',
                      _PairStep.completed,
                    ),
              child: const Text('Scan confirmation'),
            ),
          if (code != null) ...[
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: _busy
                  ? null
                  : () => _printPairingCode(code, instruction),
              icon: const Icon(Icons.print_outlined),
              label: const Text('Print QR code'),
            ),
            const SizedBox(height: 6),
            const Text(pairingPrintReminder),
          ],
          TextButton(
            onPressed: _busy
                ? null
                : () => setState(() {
                    _code = null;
                    _pairStep = _PairStep.initial;
                  }),
            child: const Text('Close code'),
          ),
        ]),
    ]);
  }

  Widget _qr(String value) => LayoutBuilder(
    builder: (context, constraints) {
      final size = min(constraints.maxWidth, 360.0);
      return Center(
        child: Semantics(
          label: 'QR code. Scan using the other device.',
          child: QrImageView(
            data: value,
            size: size,
            backgroundColor: Colors.white,
          ),
        ),
      );
    },
  );

  String _introductionStatus(Map<String, dynamic> item) {
    final status = (item['status'] as String).replaceAll('_', ' ');
    final seconds = item['expires'];
    if (seconds is! int) return status;
    final end = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
    final format = MaterialLocalizations.of(context);
    return '$status · expires ${format.formatShortDate(end)} '
        '${format.formatTimeOfDay(TimeOfDay.fromDateTime(end))}';
  }

  Widget _introducePage() {
    final create = _panel([
      const Text(
        'Create an invitation',
        style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 12),
      if (_senderLookup case final lookup?)
        _lookupScope(lookup, () {
          _senderLookup = null;
          _senderId.clear();
          _senderName.clear();
          _introductionCode = null;
        }),
      _field(
        _senderId,
        'Verified sender device ID',
        hint: 'Confirm this ID through a trusted channel.',
        readOnly: _senderLookup != null,
      ),
      _field(
        _senderName,
        'Name of the sender',
        readOnly: _senderLookup != null,
      ),
      const Text('Choose four directly paired introducers.'),
      for (final contact in _contacts.where(
        (item) => _provenance(item['provenance']) == 'Paired in person',
      ))
        CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(contact['name'] as String? ?? 'Contact'),
          subtitle: Text(contact['id'] as String),
          value: _routes.contains(contact['id']),
          onChanged: _busy
              ? null
              : (on) {
                  setState(() {
                    final id = contact['id'] as String;
                    if (on == true && _routes.length < 4) _routes.add(id);
                    if (on == false) _routes.remove(id);
                  });
                },
        ),
      FilledButton(
        onPressed: _busy || _routes.length != 4 || !_lookupReady(_senderLookup)
            ? null
            : _invite,
        child: const Text('Create introduction invitation'),
      ),
      if (_introductionCode case final code?
          when _lookupReady(_senderLookup)) ...[
        _qr(code),
        OutlinedButton.icon(
          onPressed: () => Clipboard.setData(ClipboardData(text: code)),
          icon: const Icon(Icons.copy),
          label: const Text('Copy introduction invitation'),
        ),
      ],
    ]);
    final use = _panel([
      const Text(
        'Use an invitation',
        style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 12),
      if (_recipientLookup case final lookup?)
        _lookupScope(lookup, () {
          _recipientLookup = null;
          _recipientId.clear();
          _recipientName.clear();
        }),
      _field(
        _recipientName,
        'Name of the recipient',
        readOnly: _recipientLookup != null,
      ),
      _field(
        _recipientId,
        'Verified recipient device ID',
        hint: 'Confirm this ID separately from the invitation.',
        readOnly: _recipientLookup != null,
      ),
      OutlinedButton(
        onPressed: _busy || !_lookupReady(_recipientLookup)
            ? null
            : _startIntroduction,
        child: const Text('Import introduction invitation'),
      ),
    ]);
    return _scroll([
      _title(
        'Introductions',
        'Choose four people or businesses that can independently identify both devices.',
      ),
      OutlinedButton.icon(
        onPressed: _busy ? null : () => _go(_Section.verify),
        icon: const Icon(Icons.fact_check_outlined),
        label: const Text('Look up an identity'),
      ),
      const SizedBox(height: 14),
      if (_introFocus == VerificationUse.recipient) use else create,
      const SizedBox(height: 14),
      if (_introFocus == VerificationUse.recipient) create else use,
      if (_introductions.isNotEmpty) ...[
        const SizedBox(height: 18),
        const Text(
          'Introduction activity',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        for (final item in _introductions)
          ListTile(
            title: Text('${item['sender_name']} to ${item['recipient_name']}'),
            subtitle: item['status'] == 'forwardable'
                ? SelectableText(
                    'From ${item['sender_id']}\nTo ${item['recipient_id']}',
                  )
                : Text(_introductionStatus(item)),
            trailing: item['status'] == 'forwardable'
                ? OutlinedButton(
                    onPressed: _busy
                        ? null
                        : () => _run(() async {
                            await widget.call('intro_forward', {
                              'session': item['session'],
                              'relay': _configuredRelay(),
                            });
                          }),
                    child: const Text('Approve and forward'),
                  )
                : null,
          ),
      ],
    ]);
  }

  Widget _settingsPage() => _scroll([
    _title('This device'),
    _panel([
      _field(_deviceName, 'Device name'),
      if (_profile['id'] case final String id) ...[
        const Text('Device ID', style: TextStyle(fontWeight: FontWeight.w600)),
        Row(
          children: [
            Expanded(
              child: SelectableText(
                id,
                style: const TextStyle(fontFamily: 'monospace'),
              ),
            ),
            IconButton(
              tooltip: 'Copy device ID',
              onPressed: () => Clipboard.setData(ClipboardData(text: id)),
              icon: const Icon(Icons.copy),
            ),
          ],
        ),
        const SizedBox(height: 10),
      ],
      _field(
        _relayField,
        'Mailbox addresses',
        hint: 'One to three host:port entries, separated by commas',
      ),
      FilledButton(
        onPressed: _busy ? null : _saveDevice,
        child: const Text('Save device settings'),
      ),
    ]),
    const SizedBox(height: 14),
    _panel([const UpdateControls()]),
    if (_desktop) ...[const SizedBox(height: 14), _gatewayPanel()],
  ]);

  Widget _gatewayPanel() {
    final running = _gateway['running'] == true;
    return _panel([
      const Text(
        'Host a service',
        style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
      ),
      const SizedBox(height: 6),
      Text(
        running
            ? '${_gateway['service']} is listening at ${_gateway['listen']}.'
            : 'Connect paired contacts to an HTTP service on this computer. The gateway runs while Pairlink is open.',
      ),
      const SizedBox(height: 12),
      if (running)
        OutlinedButton(
          onPressed: _busy
              ? null
              : () => _run(() async {
                  await widget.call('gateway_stop');
                  _notice = 'Service gateway stopped.';
                }),
          child: const Text('Stop gateway'),
        )
      else ...[
        _field(
          _gatewayService,
          'Service name',
          hint: 'Name paired contacts will use',
        ),
        _field(_gatewayListen, 'Gateway address', hint: 'host:port'),
        _field(_gatewayBackend, 'Local HTTP address', hint: 'host:port'),
        FilledButton(
          onPressed: _busy
              ? null
              : () => _run(() async {
                  await widget.call('gateway_start', {
                    'service': _gatewayService.text.trim(),
                    'listen': _gatewayListen.text.trim(),
                    'backend': _gatewayBackend.text.trim(),
                  });
                  _notice = 'Service gateway started.';
                }),
          child: const Text('Start gateway'),
        ),
      ],
    ]);
  }
}

class _CodeInput extends StatefulWidget {
  const _CodeInput({required this.title});
  final String title;

  @override
  State<_CodeInput> createState() => _CodeInputState();
}

class _CodeInputState extends State<_CodeInput> {
  final _manual = TextEditingController();
  bool _returned = false;

  @override
  void dispose() {
    _manual.dispose();
    super.dispose();
  }

  void _submit(String? text) {
    if (_returned || text == null || text.trim().isEmpty) return;
    _returned = true;
    Navigator.of(context).pop(text.trim());
  }

  @override
  Widget build(BuildContext context) {
    final hasScanner = Platform.isAndroid || Platform.isIOS || Platform.isMacOS;
    return Scaffold(
      appBar: AppBar(title: Text(widget.title)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            if (hasScanner)
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 340),
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(14),
                  child: MobileScanner(
                    onDetect: (capture) {
                      for (final barcode in capture.barcodes) {
                        if (barcode.format == BarcodeFormat.qrCode &&
                            barcode.rawValue != null) {
                          _submit(barcode.rawValue);
                          return;
                        }
                      }
                    },
                    errorBuilder: (context, error) => Center(
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Text(
                          'Camera unavailable. Use a private code or the camera-less pairing flow.',
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            const SizedBox(height: 16),
            TextField(
              controller: _manual,
              autocorrect: false,
              enableSuggestions: false,
              minLines: 2,
              maxLines: 6,
              decoration: const InputDecoration(labelText: 'Enter code'),
            ),
            const SizedBox(height: 12),
            FilledButton(
              onPressed: () => _submit(_manual.text),
              child: const Text('Use this code'),
            ),
          ],
        ),
      ),
    );
  }
}
