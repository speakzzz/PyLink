"""
Tests for protocols/inspircd
"""

import unittest
from unittest.mock import patch

from pylinkirc import conf
from pylinkirc.classes import ProtocolError
from pylinkirc.protocols import inspircd

import protocol_test_fixture as ptf

CHANMODES = ('list:ban=b list:banexception=e list:invex=I param-set:limit=l param:key=k '
             'prefix:10000:voice=+v prefix:30000:op=@o simple:inviteonly=i simple:moderated=m '
             'simple:noextmsg=n simple:topiclock=t')
USERMODES = 'param-set:snomask=s simple:bot=B simple:cloak=x simple:invisible=i simple:oper=o simple:wallops=w'

class InspIRCdProtocolTest(ptf.BaseProtocolTest):
    proto_class = inspircd.InspIRCdProtocol

class InspIRCdLinkTest(unittest.TestCase):
    """Runs raw server messages through the protocol module."""

    def _connect(self, target, remote=None):
        """Links using the given target_version to a server whose newest protocol is remote."""
        self.insp4 = target == 'insp4'
        remote = remote or {'insp20': 1202, 'insp3': 1205, 'insp4': 1206}[target]
        serverdata = {'ip': '127.0.0.1', 'port': 7000, 'recvpass': 'recv', 'sendpass': 'send',
                      'protocol': 'inspircd', 'hostname': 'pylink.test', 'sid': '0AL',
                      'sidrange': '8##', 'target_version': target}
        with patch.dict(conf.conf['servers'], {'insptest': serverdata}):
            self.p = inspircd.InspIRCdProtocol('insptest')

        self.sent = []
        self.hooks = []
        self.p.send = lambda data, queue=True: self.sent.append(data)
        self.p.call_hooks = self.hooks.append
        self.p.sid = '0AL'
        self.p.servers['0AL'] = inspircd.Server(self.p, None, 'pylink.test', internal=True)
        self.p.post_connect()

        self.recv('CAPAB START %s' % remote)
        if self.insp4:
            self.recv('CAPAB MODSUPPORT :chghost chgident alias=foo')
            self.recv('CAPAB EXTBANS :acting:mute=m acting:nonick matching:account=R matching:bot=B')
            self.recv('CAPAB CAPABILITIES :CASEMAPPING=ascii EXTBANFORMAT=any MAXCHANNEL=60 MAXNICK=25')
        else:
            self.recv('CAPAB MODSUPPORT :m_chghost.so m_chgident.so')
            self.recv('CAPAB CAPABILITIES :CASEMAPPING=ascii CHANMAX=60 NICKMAX=25')
        self.recv('CAPAB CHANMODES :' + CHANMODES)
        self.recv('CAPAB USERMODES :' + USERMODES)
        self.recv('CAPAB END')
        self.recv('SERVER hub.test recv %s36D :Test hub' % ('' if self.insp4 else '0 '))
        self.recv(':36D BURST 1767052800')
        self.sent.clear()

    def recv(self, line):
        return self.p.handle_events(line)

    def _user(self, uid='36DAAAAAA', nick='alice', modes='+i'):
        ident = 'realid shownid' if self.insp4 else 'shownid'
        return self.recv(':36D UID %s 1767052800 %s real.host shown.host %s 192.0.2.1 1767052801 %s :Real Name' %
                         (uid, nick, ident, modes))

    def _channel(self):
        self._user()
        self.recv(':36D FJOIN #Chat 1767052800 +nt :o,36DAAAAAA:4')
        self.bot = self.p.spawn_client('bot', 'bot', 'bot.host').uid
        self.sent.clear()

    ### Linking

    def test_server(self):
        # InspIRCd 4 always sends CAPAB START 1206, even if we then link using 1205.
        for target, remote in (('insp3', 1205), ('insp3', 1206), ('insp4', 1206)):
            with self.subTest(target=target, remote=remote):
                self._connect(target, remote)
                self.assertEqual(self.p.uplink, '36D')
                self.recv(':36D SERVER leaf.test 36E hidden=0 :Leaf')
                self.assertEqual(self.p.servers['36E'].name, 'leaf.test')
                self.recv(':36D ENDBURST')
                self.assertTrue(self.p.connected.is_set())

    def test_remote_too_old(self):
        with self.assertRaises(ProtocolError):
            self._connect('insp4', 1205)

    def test_send_server(self):
        for target, line in (('insp3', 'SERVER pylink.test send 0 0AL :'), ('insp4', 'SERVER pylink.test send 0AL :')):
            self._connect(target)
            self.p.post_connect()
            self.assertTrue(any(l.startswith(line) for l in self.sent), self.sent)

    def test_limits(self):
        for target in ('insp3', 'insp4'):
            self._connect(target)
            self.assertEqual((self.p.maxnicklen, self.p.maxchanlen), (25, 60))

    def test_modules(self):
        for target in ('insp3', 'insp4'):
            with self.subTest(target=target):
                self._connect(target)
                self.assertIn('m_chghost.so', self.p._modsupport)
                # The format used here depends on the InspIRCd version
                for name in ('chghost', 'm_chghost.so'):
                    self.recv(':36D METADATA * modules :-' + name)
                    self.assertNotIn('m_chghost.so', self.p._modsupport)
                    self.recv(':36D METADATA * modules :+%s=data' % name)
                    self.assertIn('m_chghost.so', self.p._modsupport)

    def test_extbans(self):
        self._connect('insp4')
        self.assertEqual(self.p.extbans_acting, {'quiet': 'm:', 'ban_nonick': 'nonick:'})
        self.assertEqual(self.p.extbans_matching, {'ban_account': 'R:'})
        self.recv('CAPAB CAPABILITIES :EXTBANFORMAT=name')
        self.assertEqual(self.p.extbans_matching, {'ban_account': 'account:'})

        self._connect('insp3')
        self.assertEqual(self.p.extbans_acting['ban_blockcaps'], 'B:')
        self._connect('insp3', 1206)
        self.assertNotIn('ban_blockcaps', self.p.extbans_acting)

    ### Users

    def test_uid(self):
        for target in ('insp3', 'insp4'):
            with self.subTest(target=target):
                self._connect(target)
                self._user(modes='+iosw +Kk')
                user = self.p.users['36DAAAAAA']
                self.assertEqual((user.nick, user.ident, user.host, user.realhost, user.ip, user.realname),
                                 ('alice', 'shownid', 'shown.host', 'real.host', '192.0.2.1', 'Real Name'))
                self.assertEqual(user.modes, {('i', None), ('o', None), ('s', '+Kk'), ('w', None)})
                self.assertTrue(self.p.is_oper('36DAAAAAA'))

    def test_spawn_client(self):
        for target, idents in (('insp3', 'me'), ('insp4', 'me me')):
            self._connect(target)
            self.p.spawn_client('bot', 'me', 'my.host', ts=1767052800, realname='Bot', modes={('+i', None)})
            self.assertEqual(self.sent, [':0AL UID 0ALAAAAAA 1767052800 bot my.host my.host %s 0.0.0.0 '
                                         '1767052800 +i + :Bot' % idents])

    def test_fhost_fident(self):
        self._connect('insp4')
        self._user()
        user = self.p.users['36DAAAAAA']
        self.assertIsNone(self.recv(':36DAAAAAA FHOST * new.real'))
        self.assertIsNone(self.recv(':36DAAAAAA FIDENT * newreal'))
        self.assertEqual((user.host, user.realhost, user.ident), ('shown.host', 'new.real', 'shownid'))
        self.recv(':36DAAAAAA FHOST new.shown *')
        self.recv(':36DAAAAAA FIDENT newid *')
        self.assertEqual((user.host, user.realhost, user.ident), ('new.shown', 'new.real', 'newid'))

        self._connect('insp3')
        self._user()
        self.recv(':36DAAAAAA FHOST new.shown')
        self.assertEqual(self.p.users['36DAAAAAA'].host, 'new.shown')

    def test_metadata(self):
        self._connect('insp4')
        self._channel()
        self.hooks.clear()
        self.recv(':36D METADATA 36DAAAAAA accountname :alice')
        self.recv(':36D METADATA 36DAAAAAA accountname')
        self.recv(':36D METADATA @ 36DAAAAAA #Chat 1767052800 4 somekey :somevalue')
        self.recv(':36D METADATA #Chat 1767052800 mlock :nt')
        self.assertEqual(self.hooks, [
            ['36DAAAAAA', 'CLIENT_SERVICES_LOGIN', {'text': 'alice'}],
            ['36DAAAAAA', 'CLIENT_SERVICES_LOGIN', {'text': ''}],
            ['36DAAAAAA', 'CLIENT_MEMBERSHIP_METADATA', {'channel': '#Chat', 'key': 'somekey', 'value': 'somevalue'}],
            ['36D', 'CHANNEL_METADATA', {'channel': '#Chat', 'key': 'mlock', 'value': 'nt'}],
        ])
        self.recv(':36D METADATA 36DAAAAAA ssl_cert :vtrsE fingerprint')
        self.assertTrue(self.p.users['36DAAAAAA'].ssl)

    def test_squery(self):
        self._connect('insp4')
        self._channel()
        result = self.recv(':36DAAAAAA SQUERY %s :help' % self.bot)
        self.assertEqual((result[1], result[2]['target'], result[2]['text']), ('SQUERY', self.bot, 'help'))
        self.assertEqual(self.p.hook_map['SQUERY'], 'PRIVMSG')

    def test_kill(self):
        self._connect('insp4')
        self._channel()
        self.p.kill(self.bot, '36DAAAAAA', 'bad')
        self.assertEqual(self.sent, [':%s KILL 36DAAAAAA :Killed (bot (bad))' % self.bot])

    ### Channels

    def test_lmode(self):
        self._connect('insp4')
        self._channel()
        result = self.recv(':36D LMODE #Chat 1767052800 b *!*@bad.host alice 1767052900 m:*!*@quiet alice 1767052901')
        self.assertEqual(self.p.channels['#chat'].modes,
                         {('n', None), ('t', None), ('b', '*!*@bad.host'), ('b', 'm:*!*@quiet')})
        self.assertEqual(result[2]['modes'], [('+b', '*!*@bad.host'), ('+b', 'm:*!*@quiet')])

        # Too new, and for a channel that doesn't exist
        self.assertIsNone(self.recv(':36D LMODE #Chat 1767052999 b new!*@* alice 1767052900'))
        self.assertIsNone(self.recv(':36D LMODE #none 1767052800 b new!*@* alice 1767052900'))
        self.assertNotIn(('b', 'new!*@*'), self.p.channels['#chat'].modes)
        self.assertNotIn('#none', self.p.channels)

    def test_kick(self):
        for target in ('insp3', 'insp4'):
            with self.subTest(target=target):
                self._connect(target)
                self._channel()
                self.p.kick(self.bot, '#chat', '36DAAAAAA')
                self.assertEqual(self.sent, [':%s KICK #chat 36DAAAAAA 4 :No reason given' % self.bot])
                self.assertNotIn('36DAAAAAA', self.p.channels['#chat'].users)

                # The new membership has its own ID
                self.recv(':36DAAAAAA IJOIN #Chat 9')
                self.p.kick(self.bot, '#Chat', '36DAAAAAA', 'bye')
                self.assertEqual(self.sent[-1], ':%s KICK #Chat 36DAAAAAA 9 :bye' % self.bot)

    def test_ijoin_prefix(self):
        self._connect('insp4')
        self._channel()
        self._user('36DAAAAAB', 'bob')
        self.recv(':36DAAAAAB IJOIN #Chat 5 1767052800 o')
        self.assertTrue(self.p.channels['#chat'].is_op('36DAAAAAB'))

    def test_membids_cleanup(self):
        self._connect('insp4')
        self._channel()
        self.p.join(self.bot, '#chat')
        self.assertTrue(self.sent[-1].endswith(' :,%s:1' % self.bot), self.sent)
        self.assertEqual(self.p._membids, {'36DAAAAAA': {'#chat': '4'}, self.bot: {'#chat': '1'}})
        self.p.part(self.bot, '#Chat')
        self.assertEqual(self.p._membids[self.bot], {})

        self.p.sjoin('0AL', '#chat', [('o', self.bot)])
        self.assertIn('o,%s:2' % self.bot, self.sent[-1])
        self.recv(':36DAAAAAA KICK #chat %s 2 :out' % self.bot)
        self.assertEqual(self.p._membids[self.bot], {})

        self.p.quit(self.bot, 'bye')
        self.assertNotIn(self.bot, self.p._membids)

        self.recv(':36D SERVER leaf.test 36E :Leaf')
        self.recv(':36E UID 36EAAAAAA 1767052800 carol h h i i 192.0.2.2 1767052801 + :c')
        self.recv(':36E FJOIN #Chat 1767052800 + :,36EAAAAAA:7')
        self.assertIn('36EAAAAAA', self.p._membids)
        self.recv(':36D SQUIT 36E :split')
        self.assertNotIn('36EAAAAAA', self.p._membids)

        self.recv(':36DAAAAAA QUIT :bye')
        self.assertEqual(self.p._membids, {})

if __name__ == '__main__':
    unittest.main()
