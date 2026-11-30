@load base/frameworks/notice
@load base/frameworks/sumstats

module LocalScan;

export {
    redef enum Notice::Type += {
        Port_Scan_Detected
    };
}

event zeek_init()
{
    local r1 = SumStats::Reducer(
        $stream="local.failed_conns",
        $apply=set(SumStats::SUM)
    );
    SumStats::create([
        $name="local-scan-detect",
        $epoch=30secs,
        $reducers=set(r1),
        $threshold=16.0,
        $threshold_val(key: SumStats::Key, result: SumStats::Result): double = {
            return result["local.failed_conns"]$sum;
        },
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = {
            local count_val = result["local.failed_conns"]$sum;
            NOTICE([
                $note=Port_Scan_Detected,
                $src=key$host,
                $msg=fmt("Balayage detecte depuis %s (%.0f connexions infructueuses S0/REJ en 30s)", key$host, count_val),
                $identifier=cat(key$host)
            ]);
        }
    ]);
}

event connection_state_remove(c: connection)
{
    if ( c$conn?$conn_state && (c$conn$conn_state == "S0" || c$conn$conn_state == "REJ") ) {
        SumStats::observe("local.failed_conns", SumStats::Key($host=c$id$orig_h), SumStats::Observation($num=1));
    }
}
