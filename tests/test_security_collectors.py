import unittest
from ops.security_collector import convert, observed_at
from ops.private_dast import validate

class SecurityCollectorTests(unittest.TestCase):
    def test_suricata_sanitizes_raw_data(self):
        item=convert("suricata",{"event_type":"alert","src_ip":"192.0.2.1","alert":{"signature_id":42,"severity":1,"signature":"raw text"}},1700000000)
        self.assertEqual(item["summary"],"Suricata assinatura 42")
        self.assertEqual(item["severity"],"high")
        self.assertNotIn("192.0.2.1",str(item))
        self.assertEqual(item["observed"],1700000000)

    def test_original_event_timestamp(self):
        self.assertEqual(observed_at({"timestamp":"2023-11-14T22:13:20Z"}),1700000000)
        self.assertEqual(observed_at({"unixTime":"1700000000"}),1700000000)
        item=convert("suricata",{"timestamp":"2023-11-14T22:13:20+00:00","event_type":"alert","alert":{"signature_id":42,"severity":1}})
        self.assertEqual(item["observed"],1700000000)

    def test_wazuh_and_defender(self):
        self.assertEqual(convert("wazuh",{"rule":{"id":"123","level":14}},1700000000)["severity"],"critical")
        self.assertIsNone(convert("defender",{"Id":1},1700000000))
        self.assertEqual(convert("defender",{"Id":1116},1700000000)["severity"],"high")

    def test_lab_rejects_shared_or_external_network(self):
        network={"Name":"lab","Driver":"bridge","Internal":True,"Containers":{"id":{}}}
        container={"Id":"id","State":{"Running":True},"NetworkSettings":{"Networks":{"lab":{"IPAddress":"172.20.0.2"}},"Ports":{}}}
        self.assertEqual(validate(network,container,"lab",8080),"http://172.20.0.2:8080")
        with self.assertRaises(ValueError): validate(dict(network,Internal=False),container,"lab",8080)
        with self.assertRaises(ValueError): validate(dict(network,Containers={"id":{},"other":{}}),container,"lab",8080)
        with self.assertRaises(ValueError): validate(network,container,"lab",0)
