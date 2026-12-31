# replace the `runmode: workers` to `runmode: autofp` in `/etc/suricata/suricata.yaml` for analyzing the offline pcap
sed -i 's/runmode: workers/runmode: autofp/g' /etc/suricata/suricata.yaml

# add the `print(syslog_format_message)` in the first line of the function `sendToSyslogServer` in `/etc/suricata/http_custom.lua`
sed -i 's/--print(message)/print(message)/g' /etc/suricata/http_custom.lua

# Test all targets in /tmp/targets/
for target in target/*/; do
    target_name=$(basename "$target")
    echo "Testing target: $target_name"

    # Run suricata on the capture.pcap file for this target
    /usr/bin/suricata -c /etc/suricata/suricata.yaml -r "$target/capture.pcap" -l /tmp/ -k none &> /tmp/suricata.log

    # Check if /tmp/suricata.log contains all lines from the expected http.log 
    if grep -Fxf "$target/http.log" /tmp/suricata.log > /dev/null; then
        echo "Test Passed: $target_name: /tmp/suricata.log contains all content from http.log"
    else
        echo "Test Failed: $target_name: /tmp/suricata.log is missing some content from http.log" >&2
        exit 1
    fi
done

# test if required lua packages are installed
for module in socket json; do 
    lua -e "require('$module')" 2>/dev/null && echo "Test Passed: $module test success" || { echo "$module test failed" && exit 1; }
done

# h2c shipper: its Go tests run while the image is built; here, that the binary runs in it
echo '{"event_type":"http","flow_id":1,"timestamp":"2026-12-27T01:02:03.5+0000","http":{"url":"/h2c","http2":{"stream_id":1}}}' > /tmp/h2c-test.json
H2C_PRINT=true H2C_HOLD_SECS=0 H2C_EVE_GLOB=/tmp/h2c-test.json timeout 3 h2c-shipper syslog 2>/dev/null | grep -q 'version="HTTP/2" uri_path="/h2c"' \
    && echo "Test Passed: h2c-shipper" || { echo "h2c-shipper test failed" && exit 1; }
