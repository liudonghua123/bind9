.. Copyright (C) Internet Systems Consortium, Inc. ("ISC")
..
.. SPDX-License-Identifier: MPL-2.0
..
.. This Source Code Form is subject to the terms of the Mozilla Public
.. License, v. 2.0.  If a copy of the MPL was not distributed with this
.. file, you can obtain one at https://mozilla.org/MPL/2.0/.
..
.. See the COPYRIGHT file distributed with this work for additional
.. information regarding copyright ownership.

.. highlight: console

.. iscman:: nslookup
.. program:: nslookup
.. _man_nslookup:

nslookup - query Internet name servers interactively
----------------------------------------------------

Synopsis
~~~~~~~~

:program:`nslookup` [-option ...] [name | -] [server]

Description
~~~~~~~~~~~

:program:`nslookup` is a program to query Internet domain name servers.
:program:`nslookup` has two modes: interactive and non-interactive. Interactive
mode allows the user to query name servers for information about various
hosts and domains or to print a list of hosts in a domain.
Non-interactive mode prints just the name and requested
information for a host or domain.

Arguments
~~~~~~~~~

Interactive mode is entered in the following cases:

a. when no arguments are given (the default name server is used);

b. when the first argument is a hyphen (-) and the second argument is
   the host name or Internet address of a name server.

Non-interactive mode is used when the name or Internet address of the
host to be looked up is given as the first argument. The optional second
argument specifies the host name or address of a name server.

Options
~~~~~~~

Options can be specified on the command line if they precede the
arguments and are prefixed with a hyphen. For example, to enter
interactive mode with the default query type changed to host information
and an initial timeout of 10 seconds, type:

::

   nslookup -type=hinfo -timeout=10

Some options set or reset a flag; these may be preceded by the string
``no`` to negate their meaning. Other options assign a value and have the
form ``-keyword=value``. Option names cannot be abbreviated freely; the
short forms are listed with each option.

In interactive mode, the same options can be changed with the ``set``
command; the leading hyphen is omitted there. The options are:

.. option:: -all

   This option prints the current values of the frequently used options.
   Information about the current default server and host is
   also printed.

.. option:: -class=value

   This option changes the query class to one of:

   ``IN``
      the Internet class

   ``CH``
      the Chaos class

   ``HS``
      the Hesiod class

   ``ANY``
      wildcard

   The class specifies the protocol group of the information. The default
   is ``IN``. This option can be abbreviated to ``-cl=value``.

.. option:: -d2, -nod2

   This option turns debugging mode on [or off]. Debugging mode displays
   more about what :program:`nslookup` is doing. The default is ``-nod2``.

.. option:: -debug, -nodebug

   This option turns on [or off] the display of the full response packet, and any
   intermediate response packets, when searching. The default is
   ``-nodebug``. This option can be abbreviated to ``-[no]deb``.

.. option:: -domain=name

   This option sets the search list to ``name`` and enables search list
   processing as if the :option:`-search` option were given. This option
   can be abbreviated to ``-do=name``.

.. option:: -fail, -nofail

   This option controls what happens when a name server responds with
   SERVFAIL or a referral: with ``-fail`` the query is terminated, with
   ``-nofail`` the next name server is tried. The default is ``-nofail``.

.. option:: -ndots=number

   This option sets the number of dots (label separators) in a domain that
   disables searching. Absolute names always stop searching. ``number``
   can be at most 128.

.. option:: -port=value

   This option changes the default TCP/UDP name server port to ``value`` from
   its default, port 53. This option can be abbreviated to ``-po=value``.

.. option:: -querytype=value, -type=value

   This option changes the type of the information query to ``value``. The
   defaults are A and then AAAA. ``-querytype`` can also be written as
   ``-query=value``, ``-qu=value``, or ``-q=value``; ``-type`` can be
   abbreviated to ``-ty=value``.

   Please note that it is only possible to specify one query type. Only the default
   behavior looks up both when an alternative is not specified.

.. option:: -recurse, -norecurse

   This option tells [or does not tell] the name server to query other servers if it does not have
   the information. The default is ``-recurse``. This option can be
   abbreviated to ``-[no]rec``.

.. option:: -retry=number

   This option sets the number of times a query is tried to ``number``.
   Despite the name, the first attempt is included in the count, so
   ``-retry=1`` sends each query only once. This option can be
   abbreviated to ``-ret=number``.

.. option:: -search, -nosearch

   This option uses [or does not use] the search list: if the lookup
   request does not end with a trailing period, the domain names in the
   search list are appended to the request until an answer is received.
   See also :option:`-ndots`.
   The default is ``-search``. This option can be abbreviated to ``-[no]sea``.

.. option:: -timeout=number

   This option changes the initial timeout interval to wait for a reply to
   ``number``, in seconds. This option can be abbreviated to
   ``-t=number``.

.. option:: -vc, -novc

   This option uses [or does not use] a virtual circuit (TCP) when sending
   requests to the server. The default is ``-novc``, except that queries
   of type ANY are sent over TCP unless ``-vc`` or ``-novc`` is given
   explicitly.

.. option:: -version

   This option causes :program:`nslookup` to print the version number
   and immediately exit.

Interactive Commands
~~~~~~~~~~~~~~~~~~~~

``host [server]``
   This command looks up information for ``host`` using the current default server or
   using ``server``, if specified. If ``host`` is an Internet address and the
   query type is A or PTR, the name of the host is returned. If ``host`` is
   a name and does not have a trailing period (``.``), the search list is used
   to qualify the name.

   To look up a host not in the current domain, append a period to the
   name.

``server domain`` | ``lserver domain``
   These commands change the default server to ``domain``; ``lserver`` uses the initial
   server to look up information about ``domain``, while ``server`` uses the
   current default server. If an authoritative answer cannot be found,
   the names of servers that might have the answer are returned.

``root``
   This command is not implemented.

``finger``
   This command is not implemented.

``ls``
   This command is not implemented.

``view``
   This command is not implemented.

``help``
   This command is not implemented.

``?``
   This command is not implemented.

``exit``
   This command exits the program.

``set keyword[=value]``
   This command is used to change state information that affects the
   lookups. ``keyword`` is any of the options described in the Options
   section, without the leading hyphen; for example, ``set type=mx``.

Return Values
~~~~~~~~~~~~~

:program:`nslookup` returns with an exit status of 1 if any query failed, and 0
otherwise.

IDN Support
~~~~~~~~~~~

If :program:`nslookup` has been built with IDN (internationalized domain name)
support, it can accept and display non-ASCII domain names. :program:`nslookup`
appropriately converts character encoding of a domain name before sending
a request to a DNS server or displaying a reply from the server.
To turn off IDN support, define the ``IDN_DISABLE``
environment variable. IDN support is disabled if the variable is set
when :program:`nslookup` runs, or when the standard output is not a tty.

Files
~~~~~

``/etc/resolv.conf``

See Also
~~~~~~~~

:iscman:`dig(1) <dig>`, :iscman:`host(1) <host>`, :iscman:`named(8) <named>`.
