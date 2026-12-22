import datetime as dt
import unittest
from unittest.mock import patch, Mock
import runner as r

class NewsTests(unittest.TestCase):
    def test_canonical(self):
        self.assertEqual(r.canonical('https://Example.org/a?utm_source=x&b=2#abc'),'https://example.org/a?b=2')
        self.assertIsNone(r.canonical('javascript:alert(1)'))
    def test_rss_filter(self):
        raw=b'''<rss><channel><item><title>Moscow &amp; news</title><link>https://example.org/a?utm_source=x</link><pubDate>Tue, 22 Dec 2026 00:00:00 GMT</pubDate><description><![CDATA[<b>hello</b>]]></description></item></channel></rss>'''
        feed={'category':'world','name':'Example','match':'moscow'}
        cutoff=dt.datetime(2026,12,21,tzinfo=r.UTC)
        items=r.rss_items(raw,feed,cutoff)
        self.assertEqual(len(items),1)
        self.assertEqual(items[0]['desc'],'hello')
        self.assertEqual(items[0]['id'],'rss:https://example.org/a')
        self.assertEqual(r.rss_items(raw,{**feed,'match':'other'},cutoff),[])
        self.assertEqual(r.rss_items(raw,feed,cutoff+dt.timedelta(days=2)),[])
    def test_atom(self):
        raw=b'''<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>News</title><link href="https://example.org/a"/><updated>2026-12-22T00:00:00Z</updated><summary>Test</summary></entry></feed>'''
        self.assertEqual(len(r.rss_items(raw,{'category':'it','name':'Example'},dt.datetime(2026,12,21,tzinfo=r.UTC))),1)
    def test_nvd(self):
        c={'id':'CVE-2099-0001','published':'2099-01-01','descriptions':[{'lang':'en','value':'Test'}],'metrics':{'cvssMetricV31':[{'type':'Primary','cvssData':{'baseScore':9.8}}]}}
        data={'vulnerabilities':[{'cve':c}]}
        self.assertEqual(r.nvd_items(data)[0]['priority'],2)
        c['metrics']['cvssMetricV31'][0]['cvssData']['baseScore']=6.9
        self.assertEqual(r.nvd_items(data),[])
    def test_kev(self):
        data={'vulnerabilities':[{'cveID':'CVE-2099-0001','dateAdded':'2099-01-02','vendorProject':'Vendor','product':'Product','shortDescription':'Example','requiredAction':'Apply fixes','dueDate':'2099-01-20'}]}
        x=r.kev_items(data,dt.datetime(2099,1,1,tzinfo=r.UTC))[0]
        self.assertEqual(x['priority'],3)
        self.assertIn('CISA',r.message(x))
    def test_message_escaping(self):
        x={'id':'rss:1','title':'<X>&','desc':'<script>','source':'A&B','url':'https://example.org/?a=1&b=2','priority':0}
        m=r.message(x)
        self.assertIn('&lt;X&gt;&amp;',m)
        self.assertIn('&lt;script&gt;',m)
        self.assertNotIn('<script>',m)
    def test_baseline_and_seen(self):
        items=[{'id':str(i),'category':'cve'} for i in range(8)]
        picked, baseline=r.choose(items,{},[])
        self.assertEqual(len(picked),1); self.assertEqual(len(baseline),7)
        picked,baseline=r.choose(items,{r.digest('0'):'2026-12-22'},['cve'])
        self.assertEqual(len(picked),4); self.assertEqual(picked[0]['id'],'1'); self.assertEqual(baseline,[])
    @patch.object(r,'telegram')
    def test_setup_idempotent(self,tg):
        state=Mock(); state.data={'topics':{k:i+2 for i,k in enumerate(r.CONFIG['topics'])}}
        with patch.dict(r.os.environ,{'FORUM_TOPICS_JSON':'{}'}):
            r.configure(state,'-100123',{'status':'administrator','can_manage_topics':True})
        tg.assert_not_called()
    @patch.object(r,'telegram')
    def test_topic_routing_and_claim(self,tg):
        state=Mock(); state.data={'topics':{k:i+2 for i,k in enumerate(r.CONFIG['topics'])},'seen':{},'initialized':['cve']}
        x={'id':'nvd:CVE-2099-0001','category':'cve','title':'Test','desc':'Example','source':'NVD','url':'https://example.org','priority':2}
        def send(method,payload):
            self.assertIn(r.digest(x['id']),state.data['seen'])
            self.assertEqual(payload['message_thread_id'],state.data['topics']['cve'])
            self.assertFalse(payload['disable_notification'])
        tg.side_effect=send
        with patch.object(r.time,'sleep'):
            r.deliver(state,'-100123',[x]); r.deliver(state,'-100123',[x])
        self.assertEqual(tg.call_count,1)
    @patch.object(r,'telegram',side_effect=r.ApiError('Telegram sendMessage',400))
    def test_definite_rejection_releases_claim(self,tg):
        state=Mock(); state.data={'topics':{k:i+2 for i,k in enumerate(r.CONFIG['topics'])},'seen':{},'initialized':['cve']}
        x={'id':'nvd:CVE-2099-0001','category':'cve','title':'Test','desc':'Example','source':'NVD','url':'https://example.org','priority':2}
        with self.assertRaises(r.ApiError): r.deliver(state,'-100123',[x])
        self.assertNotIn(r.digest(x['id']),state.data['seen'])

if __name__=='__main__': unittest.main()
