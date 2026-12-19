##! Aegis packet timing log (aegis_pkts.log).
##!
##! For TCP connections to the monitored ports, records the time, direction
##! and size of each payload-carrying packet (up to max_pkts per
##! connection), so Aegis can analyze SSH keystroke timing, LLM token
##! streaming and periodic exchanges inside long connections from Zeek logs
##! alone. Only sizes and timing are logged, never payload bytes.
##!
##! Column "pkts": space-separated tokens "<ms since ts><+|-><bytes>", where
##! "+" marks originator packets, e.g. "0.0+517 12.4-1448 13.0-1448".
##! Long series are split over several rows with the same ts and uid (at most
##! chunk packets per row) to stay under Zeek's 4096-byte string field limit;
##! Aegis merges the rows.

module Aegis;

export {
	redef enum Log::ID += { PKTS_LOG };

	## Responder ports whose connections are recorded.
	option ports: set[port] = { 22/tcp, 80/tcp, 443/tcp, 8000/tcp, 8080/tcp, 8443/tcp };

	## Record every TCP connection regardless of port (more log volume).
	option all_tcp = F;

	## Maximum payload packets recorded per connection.
	option max_pkts = 2000;

	## Packets per log row (keeps the pkts field under
	## Log::default_max_field_string_bytes).
	option chunk = 200;

	type Info: record {
		ts:   time    &log;
		uid:  string  &log;
		id:   conn_id &log;
		pkts: string  &log;
	};

	global log_aegis_pkts: event(rec: Info);
}

redef record connection += {
	aegis_start: time &optional;
	aegis_pkts: vector of string &optional;
};

event zeek_init() &priority=5
	{
	Log::create_stream(Aegis::PKTS_LOG, [$columns=Info, $ev=log_aegis_pkts, $path="aegis_pkts"]);
	}

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count, payload: string)
	{
	if ( len == 0 )
		return;
	if ( ! all_tcp && c$id$resp_p !in ports )
		return;
	if ( ! c?$aegis_pkts )
		{
		c$aegis_start = network_time();
		c$aegis_pkts = vector();
		}
	if ( |c$aegis_pkts| >= max_pkts )
		return;
	local ms = interval_to_double(network_time() - c$aegis_start) * 1000.0;
	c$aegis_pkts += fmt("%.1f%s%d", ms, is_orig ? "+" : "-", len);
	}

event connection_state_remove(c: connection)
	{
	if ( ! c?$aegis_pkts || |c$aegis_pkts| == 0 )
		return;
	local part: vector of string = vector();
	for ( i in c$aegis_pkts )
		{
		part += c$aegis_pkts[i];
		if ( |part| >= chunk || i == |c$aegis_pkts| - 1 )
			{
			Log::write(Aegis::PKTS_LOG, [$ts=c$aegis_start, $uid=c$uid, $id=c$id, $pkts=join_string_vec(part, " ")]);
			part = vector();
			}
		}
	}
