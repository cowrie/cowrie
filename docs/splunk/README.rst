.. SPDX-FileCopyrightText: 2015-2021 Michel Oosterhof <michel@oosterhof.net>
..
.. SPDX-License-Identifier: BSD-3-Clause

How to send Cowrie output to Splunk
###################################

Splunk Output Module
====================

* In Splunk, enable the HTTP Event Collector (go to Settings->Add Data)
* Do not enable `Indexer Acknowledgment`
* Copy the authorization token for later use
* Modify ``cowrie.cfg`` to enable the ``[output_splunk]`` section
* Configure the URL for HTTP Event Collector and add the authorization token you copied in the previous step
* Optionally enable sourcetype, source, host and index settings
* Cowrie checks the certificate of an ``https`` collector. If the collector
  has a self-signed certificate, no events arrive and the Cowrie log shows
  ``certificate verify failed``. Give the collector a certificate from an
  authority the system trusts, or set ``verify_cert = false``. With the
  check off, anyone in the path to the collector can pose as it and read
  the token.

File Based
==========

* Collect ``var/log/cowrie/cowrie.json`` output file using Splunk

Reporting
=========

Please see: https://github.com/aplura/Tango
