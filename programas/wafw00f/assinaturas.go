package main

func wafAesecure(s *Sonda) bool {
	if s.Cabecalho(`aeSecure-code`, `.+?`, false) {
		return true
	}
	if s.Conteudo(`aesecure_denied\.png`, true) {
		return true
	}
	return false
}

func wafAiree(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Airee`, false) {
		return true
	}
	if s.Cabecalho(`X-Cache`, `(\w+\.)?airee\.cloud`, false) {
		return true
	}
	if s.Conteudo(`airee\.cloud`, true) {
		return true
	}
	return false
}

func wafAirlock(s *Sonda) bool {
	if s.Cookie(`^al[_-]?(sess|lb)=`, false) {
		return true
	}
	if s.Conteudo(`server detected a syntax error in your request`, true) {
		return true
	}
	return false
}

func wafAlertlogic(s *Sonda) bool {
	if !(s.Conteudo(`<(title|h\d{1})>requested url cannot be found`, true)) {
		return false
	}
	if !(s.Conteudo(`we are sorry.{0,10}?but the page you are looking for cannot be found`, true)) {
		return false
	}
	if !(s.Conteudo(`back to previous page`, true)) {
		return false
	}
	if !(s.Conteudo(`proceed to homepage`, true)) {
		return false
	}
	if !(s.Conteudo(`reference id`, true)) {
		return false
	}
	return true
}

func wafAliyundun(s *Sonda) bool {
	if !(s.Conteudo(`error(s)?\.aliyun(dun)?\.(com|net)?`, true)) {
		return false
	}
	if !(s.Conteudo(`alicdn\.com\/sd\-base\/static\/\d{1,2}\.\d{1,2}\.\d{1,2}\/image\/405\.png`, true)) {
		return false
	}
	if !(s.Conteudo(`Sorry, your request has been blocked as it may cause potential threats to the server\'s security.`, true)) {
		return false
	}
	if !(s.Status(405, true)) {
		return false
	}
	return true
}

func wafAnquanbao(s *Sonda) bool {
	if s.Cabecalho(`X-Powered-By-Anquanbao`, `.+?`, false) {
		return true
	}
	if s.Conteudo(`aqb_cc/error/`, true) {
		return true
	}
	return false
}

func wafAnubis(s *Sonda) bool {
	if s.Cookie(`-anubis-auth=`, false) {
		return true
	}
	if s.Conteudo(`/\.within\.website/x/cmd/anubis/`, true) {
		return true
	}
	if s.Conteudo(`<script id="anubis_version"`, true) {
		return true
	}
	if s.Conteudo(`<script id="anubis_challenge"`, true) {
		return true
	}
	if s.Conteudo(`Protected by.*Anubis.*From.*Techaro`, true) {
		return true
	}
	if s.Conteudo(`github\.com/TecharoHQ/anubis`, true) {
		return true
	}
	return false
}

func wafAnyu(s *Sonda) bool {
	if s.Conteudo(`anyu.{0,10}?the green channel`, true) {
		return true
	}
	if s.Conteudo(`your access has been intercepted by anyu`, true) {
		return true
	}
	return false
}

func wafApplicationgateway(s *Sonda) bool {
	if (s.Conteudo(`<center>Microsoft-Azure-Application-Gateway/v2</center>`, true)) && (s.Conteudo(`<h1>403 Forbidden</h1>`, true)) {
		return true
	}
	return false
}

func wafApproach(s *Sonda) bool {
	if s.Conteudo(`approach.{0,10}?web application (firewall|filtering)`, true) {
		return true
	}
	if s.Conteudo(`approach.{0,10}?infrastructure team`, true) {
		return true
	}
	return false
}

func wafArmor(s *Sonda) bool {
	if s.Conteudo(`blocked by website protection from armor`, true) {
		return true
	}
	if s.Conteudo(`please create an armor support ticket`, true) {
		return true
	}
	return false
}

func wafArvancloud(s *Sonda) bool {
	if s.Cabecalho(`Server`, `ArvanCloud`, false) {
		return true
	}
	return false
}

func wafAspa(s *Sonda) bool {
	if s.Cabecalho(`Server`, `ASPA[\-_]?WAF`, false) {
		return true
	}
	if s.Cabecalho(`ASPA-Cache-Status`, `.+?`, false) {
		return true
	}
	return false
}

func wafAspnetgen(s *Sonda) bool {
	if s.Conteudo(`iis (\d+.)+?detailed error`, true) {
		return true
	}
	if s.Conteudo(`potentially dangerous request querystring`, true) {
		return true
	}
	if s.Conteudo(`application error from being viewed remotely (for security reasons)?`, true) {
		return true
	}
	if s.Conteudo(`An application error occurred on the server`, true) {
		return true
	}
	return false
}

func wafAstra(s *Sonda) bool {
	if s.Cookie(`^cz_astra_csrf_cookie`, false) {
		return true
	}
	if s.Conteudo(`astrawebsecurity\.freshdesk\.com`, true) {
		return true
	}
	if s.Conteudo(`www\.getastra\.com/assets/images`, true) {
		return true
	}
	return false
}

func wafAwswaf(s *Sonda) bool {
	if s.Cabecalho(`X-AMZ-ID`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`X-AMZ-Request-ID`, `.+?`, false) {
		return true
	}
	if s.Cookie(`^aws.?alb=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `aws.?elb`, true) {
		return true
	}
	if s.Cabecalho(`X-Blocked-By-WAF`, `Blocked_by_custom_response_for_AWSManagedRules.*`, false) {
		return true
	}
	return false
}

func wafAzion(s *Sonda) bool {
	if s.Cabecalho(`x-azion-edge-pop`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`x-azion-request-id`, `.+?`, false) {
		return true
	}
	return false
}

func wafBaffinbay(s *Sonda) bool {
	if s.Cabecalho(`server`, `baffin-bay-inlet`, false) {
		return true
	}
	return false
}

func wafBaidu(s *Sonda) bool {
	if s.Cabecalho(`Server`, `yunjiasu.*`, false) {
		return true
	}
	if s.Conteudo(`href="/.well-known/yunjiasu-cgi/`, true) {
		return true
	}
	if s.Conteudo(`document.cookie='yjs_use_ob=0`, true) {
		return true
	}
	return false
}

func wafBarikode(s *Sonda) bool {
	if s.Conteudo(`<strong>barikode<.strong>`, true) {
		return true
	}
	return false
}

func wafBarracuda(s *Sonda) bool {
	if s.Cookie(`^barra_counter_session=`, false) {
		return true
	}
	if s.Cookie(`^BNI__BARRACUDA_LB_COOKIE=`, false) {
		return true
	}
	if s.Cookie(`^BNI_persistence=`, false) {
		return true
	}
	if s.Cookie(`^BN[IE]S_.*?=`, false) {
		return true
	}
	if s.Conteudo(`Barracuda.Networks`, true) {
		return true
	}
	return false
}

func wafBekchy(s *Sonda) bool {
	if s.Conteudo(`Bekchy.{0,10}?Access Denied`, true) {
		return true
	}
	if s.Conteudo(`bekchy\.com/report`, true) {
		return true
	}
	return false
}

func wafBeluga(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Beluga`, false) {
		return true
	}
	if s.Cookie(`^beluga_request_trail=`, false) {
		return true
	}
	return false
}

func wafBinarysec(s *Sonda) bool {
	if s.Cabecalho(`Server`, `BinarySec`, false) {
		return true
	}
	if s.Cabecalho(`x-binarysec-via`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-binarysec-nocache`, `.+`, false) {
		return true
	}
	return false
}

func wafBitninja(s *Sonda) bool {
	if s.Conteudo(`Security check by BitNinja`, true) {
		return true
	}
	if s.Conteudo(`Visitor anti-robot validation`, true) {
		return true
	}
	return false
}

func wafBlockdos(s *Sonda) bool {
	if s.Cabecalho(`Server`, `blockdos\.net`, false) {
		return true
	}
	return false
}

func wafBluedon(s *Sonda) bool {
	if s.Cabecalho(`Server`, `BDWAF`, false) {
		return true
	}
	if s.Conteudo(`bluedon web application firewall`, true) {
		return true
	}
	return false
}

func wafBulletproof(s *Sonda) bool {
	if !(s.Conteudo(`\+?bpsMessage`, true)) {
		return false
	}
	if !(s.Conteudo(`403 Forbidden Error Page`, true)) {
		return false
	}
	if !(s.Conteudo(`If you arrived here due to a search`, true)) {
		return false
	}
	return true
}

func wafCachefly(s *Sonda) bool {
	if s.Cabecalho(`BestCDN`, `Cachefly`, false) {
		return true
	}
	if s.Cookie(`^cfly_req.*=`, false) {
		return true
	}
	return false
}

func wafCachewall(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Varnish`, false) {
		return true
	}
	if s.Cabecalho(`X-Varnish`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`X-Cachewall-Action`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`X-Cachewall-Reason`, `.+?`, false) {
		return true
	}
	if s.Conteudo(`security by cachewall`, true) {
		return true
	}
	if s.Conteudo(`403 naughty.{0,10}?not nice!`, true) {
		return true
	}
	if s.Conteudo(`varnish cache server`, true) {
		return true
	}
	return false
}

func wafCdnns(s *Sonda) bool {
	if s.Conteudo(`cdnnswaf application gateway`, true) {
		return true
	}
	return false
}

func wafCerber(s *Sonda) bool {
	if !(s.Conteudo(`your request looks suspicious or similar to automated`, true)) {
		return false
	}
	if !(s.Conteudo(`our server stopped processing your request`, true)) {
		return false
	}
	if !(s.Conteudo(`We.re sorry.{0,10}?you are not allowed to proceed`, true)) {
		return false
	}
	if !(s.Conteudo(`requests from spam posting software`, true)) {
		return false
	}
	if !(s.Conteudo(`<title>403 Access Forbidden`, true)) {
		return false
	}
	return true
}

func wafChinacache(s *Sonda) bool {
	if s.Cabecalho(`Powered-By-ChinaCache`, `.+`, false) {
		return true
	}
	return false
}

func wafChuangyu(s *Sonda) bool {
	if s.Conteudo(`www\.365cyd\.com`, true) {
		return true
	}
	if s.Conteudo(`help\.365cyd\.com/cyd\-error\-help.html\?code=403`, true) {
		return true
	}
	return false
}

func wafCiscoacexml(s *Sonda) bool {
	if s.Cabecalho(`Server`, `ACE XML Gateway`, false) {
		return true
	}
	return false
}

func wafCloudbric(s *Sonda) bool {
	if s.Conteudo(`<title>Cloudbric.{0,5}?ERROR!`, true) {
		return true
	}
	if s.Conteudo(`Your request was blocked by Cloudbric`, true) {
		return true
	}
	if s.Conteudo(`please contact Cloudbric Support`, true) {
		return true
	}
	if s.Conteudo(`cloudbric\.zendesk\.com`, true) {
		return true
	}
	if s.Conteudo(`Cloudbric Help Center`, true) {
		return true
	}
	if s.Conteudo(`malformed request syntax.{0,4}?invalid request message framing.{0,4}?or deceptive request routing`, true) {
		return true
	}
	return false
}

func wafCloudflare(s *Sonda) bool {
	if s.Cabecalho(`server`, `cloudflare`, false) {
		return true
	}
	if s.Cabecalho(`server`, `cloudflare[-_]nginx`, false) {
		return true
	}
	if s.Cabecalho(`cf-ray`, `.+?`, false) {
		return true
	}
	if s.Cookie(`__cfduid`, false) {
		return true
	}
	return false
}

func wafCloudfloordns(s *Sonda) bool {
	if s.Cabecalho(`Server`, `CloudfloorDNS(.WAF)?`, false) {
		return true
	}
	if s.Conteudo(`<(title|h\d{1})>CloudfloorDNS.{0,6}?Web Application Firewall Error`, true) {
		return true
	}
	if s.Conteudo(`www\.cloudfloordns\.com/contact`, true) {
		return true
	}
	return false
}

func wafCloudfront(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Cloudfront`, false) {
		return true
	}
	if s.Cabecalho(`Via`, `([0-9\.]+?)? \w+?\.cloudfront\.net \(Cloudfront\)`, false) {
		return true
	}
	if s.Cabecalho(`X-Amz-Cf-Id`, `.+?`, true) {
		return true
	}
	if s.Cabecalho(`X-Cache`, `Error from Cloudfront`, true) {
		return true
	}
	if s.Conteudo(`Generated by cloudfront \(CloudFront\)`, true) {
		return true
	}
	return false
}

func wafCloudprotector(s *Sonda) bool {
	if s.Conteudo(`Cloud Protector.*?by Rohde.{3,8}?Schwarz Cybersecurity`, true) {
		return true
	}
	if s.Conteudo(`<a href='https?:\/\/(?:www\.)?cloudprotector\.com\/'>R.{1,6}?S.Cloud Protector`, true) {
		return true
	}
	return false
}

func wafComodo(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Protected by COMODO WAF(.+)?`, false) {
		return true
	}
	return false
}

func wafCrawlprotect(s *Sonda) bool {
	if s.Cookie(`^crawlprotecttag=`, false) {
		return true
	}
	if s.Conteudo(`<title>crawlprotect`, true) {
		return true
	}
	if s.Conteudo(`this site is protected by crawlprotect`, true) {
		return true
	}
	return false
}

func wafDdosguard(s *Sonda) bool {
	if s.Cookie(`^__ddg1.*?=`, false) {
		return true
	}
	if s.Cookie(`^__ddg2.*?=`, false) {
		return true
	}
	if s.Cookie(`^__ddgid.*?=`, false) {
		return true
	}
	if s.Cookie(`^__ddgmark.*?=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `ddos-guard`, false) {
		return true
	}
	return false
}

func wafDenyall(s *Sonda) bool {
	if !(s.Status(200, true)) {
		return false
	}
	if !(s.Razao(`Condition Intercepted`, true)) {
		return false
	}
	return true
}

func wafDistil(s *Sonda) bool {
	if s.Conteudo(`cdn\.distilnetworks\.com/images/alvo-a\.detected\.png`, true) {
		return true
	}
	if s.Conteudo(`distilCaptchaForm`, true) {
		return true
	}
	if s.Conteudo(`distilCallbackGuard`, true) {
		return true
	}
	return false
}

func wafDosarrest(s *Sonda) bool {
	if s.Cabecalho(`X-DIS-Request-ID`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `DOSarrest(.*)?`, false) {
		return true
	}
	return false
}

func wafDotdefender(s *Sonda) bool {
	if s.Cabecalho(`X-dotDefender-denied`, `.+?`, true) {
		return true
	}
	if s.Conteudo(`dotdefender blocked your request`, true) {
		return true
	}
	if s.Conteudo(`Applicure is the leading provider of web application security`, true) {
		return true
	}
	return false
}

func wafDynamicweb(s *Sonda) bool {
	if s.Cabecalho(`X-403-Status-By`, `dw.inj.check`, true) {
		return true
	}
	if s.Conteudo(`by dynamic check(.{0,10}?module)?`, true) {
		return true
	}
	return false
}

func wafEdgecast(s *Sonda) bool {
	if s.Cabecalho(`Server`, `^ECD(.+)?`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `^ECS(.*)?`, false) {
		return true
	}
	return false
}

func wafEisoo(s *Sonda) bool {
	if s.Cabecalho(`Server`, `EisooWAF(\-AZURE)?/?`, false) {
		return true
	}
	if s.Conteudo(`<link.{0,10}?href=\"/eisoo\-firewall\-block\.css`, true) {
		return true
	}
	if s.Conteudo(`www\.eisoo\.com`, true) {
		return true
	}
	if s.Conteudo(`&copy; \d{4} Eisoo Inc`, true) {
		return true
	}
	return false
}

func wafEnvoy(s *Sonda) bool {
	if s.Cabecalho(`server`, `envoy`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-upstream-service-time`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-downstream-service-cluster`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-downstream-service-node`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-external-address`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-force-trace`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-internal`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-original-dst-host`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-original-path`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`x-envoy-local-overloaded`, `.+`, false) {
		return true
	}
	return false
}

func wafExpressionengine(s *Sonda) bool {
	if s.Cookie(`^exp_track.+?=`, false) {
		return true
	}
	if s.Cookie(`^exp_last_.+?=`, true) {
		return true
	}
	if s.Conteudo(`invalid get data`, true) {
		return true
	}
	return false
}

func wafF5bigipapm(s *Sonda) bool {
	if wafF5bigipapm_check_schema_01(s) {
		return true
	}
	if wafF5bigipapm_check_schema_02(s) {
		return true
	}
	if wafF5bigipapm_check_schema_03(s) {
		return true
	}
	return false
}

func wafF5bigipapm_check_schema_01(s *Sonda) bool {
	if !(s.Cookie(`^LastMRH_Session`, false)) {
		return false
	}
	if !(s.Cookie(`^MRHSession`, false)) {
		return false
	}
	return true
}

func wafF5bigipapm_check_schema_02(s *Sonda) bool {
	if !(s.Cookie(`^MRHSession`, false)) {
		return false
	}
	if !(s.Cabecalho(`Server`, `Big([-_])?IP`, true)) {
		return false
	}
	return true
}

func wafF5bigipapm_check_schema_03(s *Sonda) bool {
	if s.Cookie(`^F5_fullWT`, false) {
		return true
	}
	if s.Cookie(`^F5_fullWT`, false) {
		return true
	}
	if s.Cookie(`^F5_HT_shrinked`, false) {
		return true
	}
	return false
}

func wafF5bigipasm(s *Sonda) bool {
	if wafF5bigipasm_check_schema_01(s) {
		return true
	}
	if s.Cookie(`TS[a-fA-F0-9]{8}=.+`, false) {
		return true
	}
	if s.Cookie(`TS[a-fA-F0-9]{6}=.+`, false) {
		return true
	}
	return false
}

func wafF5bigipasm_check_schema_01(s *Sonda) bool {
	if !(s.Conteudo(`the requested url was rejected`, true)) {
		return false
	}
	if !(s.Conteudo(`please consult with your administrator`, true)) {
		return false
	}
	return true
}

func wafF5bigipltm(s *Sonda) bool {
	if s.Cookie(`^bigipserver`, false) {
		return true
	}
	if s.Cabecalho(`X-Cnection`, `close`, true) {
		return true
	}
	return false
}

func wafF5firepass(s *Sonda) bool {
	if wafF5firepass_check_schema_01(s) {
		return true
	}
	if wafF5firepass_check_schema_02(s) {
		return true
	}
	return false
}

func wafF5firepass_check_schema_01(s *Sonda) bool {
	if !(s.Cookie(`^VHOST`, false)) {
		return false
	}
	if !(s.Cabecalho(`Location`, `\/my\.logon\.php3`, false)) {
		return false
	}
	return true
}

func wafF5firepass_check_schema_02(s *Sonda) bool {
	if !(s.Cookie(`^F5_fire.+?`, false)) {
		return false
	}
	if !(s.Cookie(`^F5_passid_shrinked`, false)) {
		return false
	}
	return true
}

func wafF5trafficshield(s *Sonda) bool {
	if s.Cookie(`^ASINFO=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `F5-TrafficShield`, false) {
		return true
	}
	return false
}

func wafFastly(s *Sonda) bool {
	if s.Cabecalho(`X-Fastly-Request-ID`, `\w+`, false) {
		return true
	}
	if s.Cabecalho(`X-Served-By`, `^cache-[a-z]{3}\d+-[A-Z]{3}`, false) {
		return true
	}
	return false
}

func wafFortigate(s *Sonda) bool {
	if wafFortigate_check_schema_01(s) {
		return true
	}
	if wafFortigate_check_schema_02(s) {
		return true
	}
	return false
}

func wafFortigate_check_schema_01(s *Sonda) bool {
	if !(s.Conteudo(`//globalurl.fortinet.net`, true)) {
		return false
	}
	if !(s.Conteudo(`FortiGate Application Control`, true)) {
		return false
	}
	return true
}

func wafFortigate_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`Web Application Firewall`, true)) {
		return false
	}
	if !(s.Conteudo(`Event ID`, true)) {
		return false
	}
	if !(s.Conteudo(`//globalurl.fortinet.net`, true)) {
		return false
	}
	return true
}

func wafFortiguard(s *Sonda) bool {
	if wafFortiguard_check_schema(s) {
		return true
	}
	return false
}

func wafFortiguard_check_schema(s *Sonda) bool {
	if s.Conteudo(`FortiGuard Intrusion Prevention`, true) {
		return true
	}
	if s.Conteudo(`//globalurl.fortinet.net`, true) {
		return true
	}
	return false
}

func wafFortiweb(s *Sonda) bool {
	if wafFortiweb_check_schema_01(s) {
		return true
	}
	if wafFortiweb_check_schema_02(s) {
		return true
	}
	return false
}

func wafFortiweb_check_schema_01(s *Sonda) bool {
	if s.Cookie(`^FORTIWAFSID=`, false) {
		return true
	}
	if s.Conteudo(`.fgd_icon`, true) {
		return true
	}
	return false
}

func wafFortiweb_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`fgd_icon`, true)) {
		return false
	}
	if !(s.Conteudo(`web.page.blocked`, true)) {
		return false
	}
	if !(s.Conteudo(`url`, true)) {
		return false
	}
	if !(s.Conteudo(`attack.id`, true)) {
		return false
	}
	if !(s.Conteudo(`message.id`, true)) {
		return false
	}
	if !(s.Conteudo(`client.ip`, true)) {
		return false
	}
	return true
}

func wafFrontdoor(s *Sonda) bool {
	if s.Cabecalho(`X-Azure-Ref`, `.+?`, false) {
		return true
	}
	return false
}

func wafGcparmor(s *Sonda) bool {
	if s.Cabecalho(`Via`, `1.1 google`, false) {
		return true
	}
	return false
}

func wafGodaddy(s *Sonda) bool {
	if s.Conteudo(`GoDaddy (security|website firewall)`, true) {
		return true
	}
	return false
}

func wafGreywizard(s *Sonda) bool {
	if s.Cabecalho(`Server`, `greywizard`, false) {
		return true
	}
	if s.Conteudo(`<(title|h\d{1})>Grey Wizard`, true) {
		return true
	}
	if s.Conteudo(`contact the website owner or Grey Wizard`, true) {
		return true
	}
	if s.Conteudo(`We.ve detected attempted attack or non standard traffic from your ip address`, true) {
		return true
	}
	return false
}

func wafHuaweicloud(s *Sonda) bool {
	if s.Cookie(`^HWWAFSESID=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `HuaweiCloudWAF`, false) {
		return true
	}
	if s.Conteudo(`hwclouds\.com`, true) {
		return true
	}
	if s.Conteudo(`hws_security@`, true) {
		return true
	}
	return false
}

func wafHyperguard(s *Sonda) bool {
	if s.Cookie(`^WODSESSION=`, false) {
		return true
	}
	return false
}

func wafIbmdatapower(s *Sonda) bool {
	if s.Cabecalho(`X-Backside-Transport`, `(OK|FAIL)`, false) {
		return true
	}
	return false
}

func wafImunify360(s *Sonda) bool {
	if s.Cabecalho(`Server`, `imunify360.{0,10}?`, false) {
		return true
	}
	if s.Conteudo(`protected.by.{0,10}?imunify360`, true) {
		return true
	}
	if s.Conteudo(`powered.by.{0,10}?imunify360`, true) {
		return true
	}
	if s.Conteudo(`imunify360.preloader`, true) {
		return true
	}
	return false
}

func wafIncapsula(s *Sonda) bool {
	if s.Cookie(`^incap_ses.*?=`, false) {
		return true
	}
	if s.Cookie(`^visid_incap.*?=`, false) {
		return true
	}
	if s.Conteudo(`incapsula incident id`, true) {
		return true
	}
	if s.Conteudo(`powered by incapsula`, true) {
		return true
	}
	if s.Conteudo(`/_Incapsula_Resource`, true) {
		return true
	}
	return false
}

func wafIndusguard(s *Sonda) bool {
	if s.Cabecalho(`Server`, `IF_WAF`, false) {
		return true
	}
	if s.Conteudo(`This website is secured against online attacks. Your request was blocked`, true) {
		return true
	}
	return false
}

func wafInstartdx(s *Sonda) bool {
	if wafInstartdx_check_schema_01(s) {
		return true
	}
	if wafInstartdx_check_schema_02(s) {
		return true
	}
	return false
}

func wafInstartdx_check_schema_01(s *Sonda) bool {
	if s.Cabecalho(`X-Instart-Request-ID`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`X-Instart-Cache`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`X-Instart-WL`, `.+`, false) {
		return true
	}
	return false
}

func wafInstartdx_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`the requested url was rejected`, true)) {
		return false
	}
	if !(s.Conteudo(`please consult with your administrator`, true)) {
		return false
	}
	if !(s.Conteudo(`your support id is`, true)) {
		return false
	}
	return true
}

func wafIsaserver(s *Sonda) bool {
	if s.Conteudo(`The.{0,10}?(isa.)?server.{0,10}?denied the specified uniform resource locator \(url\)`, true) {
		return true
	}
	return false
}

func wafJanusec(s *Sonda) bool {
	if s.Conteudo(`janusec application gateway`, true) {
		return true
	}
	return false
}

func wafJiasule(s *Sonda) bool {
	if s.Cabecalho(`Server`, `jiasule\-waf`, false) {
		return true
	}
	if s.Cookie(`^jsl_tracking(.+)?=`, false) {
		return true
	}
	if s.Cookie(`__jsluid=`, false) {
		return true
	}
	if s.Conteudo(`notice\-jiasule`, true) {
		return true
	}
	if s.Conteudo(`static\.jiasule\.com`, true) {
		return true
	}
	return false
}

func wafKemp(s *Sonda) bool {
	if (s.Cabecalho(`X-ServedBy`, `KEMP-LM`, false)) && (s.Status(403, true)) && (s.Conteudo(`<title>403 Forbidden</title>`, true)) {
		return true
	}
	return false
}

func wafKeycdn(s *Sonda) bool {
	if s.Cabecalho(`Server`, `KeyCDN`, false) {
		return true
	}
	return false
}

func wafKnownsec(s *Sonda) bool {
	if s.Conteudo(`/ks[-_]waf[-_]error\.png`, true) {
		return true
	}
	return false
}

func wafKona(s *Sonda) bool {
	if s.Cabecalho(`Server`, `AkamaiGHost`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `AkamaiGHost`, true) {
		return true
	}
	return false
}

func wafLimelight(s *Sonda) bool {
	if s.Cookie(`^limelight`, false) {
		return true
	}
	if s.Cookie(`^l[mg]_sessid=`, false) {
		return true
	}
	return false
}

func wafLink11(s *Sonda) bool {
	if wafLink11_check_schema_01(s) {
		return true
	}
	return false
}

func wafLink11_check_schema_01(s *Sonda) bool {
	if s.Cabecalho(`server`, `rhino-core-shield`, false) {
		return true
	}
	return false
}

func wafLitespeed(s *Sonda) bool {
	if wafLitespeed_check_schema_01(s) {
		return true
	}
	if wafLitespeed_check_schema_02(s) {
		return true
	}
	return false
}

func wafLitespeed_check_schema_01(s *Sonda) bool {
	if !(s.Cabecalho(`Server`, `LiteSpeed`, false)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafLitespeed_check_schema_02(s *Sonda) bool {
	if s.Conteudo(`Proudly powered by litespeed web server`, true) {
		return true
	}
	if s.Conteudo(`www\.litespeedtech\.com/error\-page`, true) {
		return true
	}
	return false
}

func wafMalcare(s *Sonda) bool {
	if s.Conteudo(`firewall.{0,15}?powered.by.{0,15}?malcare.{0,15}?pro`, true) {
		return true
	}
	if s.Conteudo(`blocked because of malicious activities`, true) {
		return true
	}
	return false
}

func wafMaxcdn(s *Sonda) bool {
	if s.Cabecalho(`X-CDN`, `maxcdn`, false) {
		return true
	}
	return false
}

func wafMissioncontrol(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Mission Control Application Shield`, false) {
		return true
	}
	return false
}

func wafModsecurity(s *Sonda) bool {
	if wafModsecurity_check_schema_01(s) {
		return true
	}
	if wafModsecurity_check_schema_02(s) {
		return true
	}
	if wafModsecurity_check_schema_03(s) {
		return true
	}
	return false
}

func wafModsecurity_check_schema_01(s *Sonda) bool {
	if s.Cabecalho(`Server`, `(mod_security|Mod_Security|NOYB)`, false) {
		return true
	}
	if s.Conteudo(`This error was generated by Mod.?Security`, true) {
		return true
	}
	if s.Conteudo(`rules of the mod.security.module`, true) {
		return true
	}
	if s.Conteudo(`mod.security.rules triggered`, true) {
		return true
	}
	if s.Conteudo(`Protected by Mod.?Security`, true) {
		return true
	}
	if s.Conteudo(`/modsecurity[\-_]errorpage/`, true) {
		return true
	}
	if s.Conteudo(`modsecurity iis`, true) {
		return true
	}
	return false
}

func wafModsecurity_check_schema_02(s *Sonda) bool {
	if !(s.Razao(`ModSecurity Action`, true)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafModsecurity_check_schema_03(s *Sonda) bool {
	if !(s.Razao(`ModSecurity Action`, true)) {
		return false
	}
	if !(s.Status(406, true)) {
		return false
	}
	return true
}

func wafNaxsi(s *Sonda) bool {
	if s.Cabecalho(`X-Data-Origin`, `^naxsi(.+)?`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `naxsi(.+)?`, false) {
		return true
	}
	if s.Conteudo(`blocked by naxsi`, true) {
		return true
	}
	if s.Conteudo(`naxsi blocked information`, true) {
		return true
	}
	return false
}

func wafNemesida(s *Sonda) bool {
	if s.Conteudo(`@?nemesida(\-security)?\.com`, true) {
		return true
	}
	if s.Conteudo(`Suspicious activity detected.{0,10}?Access to the site is blocked`, true) {
		return true
	}
	if s.Conteudo(`nwaf@`, true) {
		return true
	}
	if s.Status(222, true) {
		return true
	}
	return false
}

func wafNetcontinuum(s *Sonda) bool {
	if s.Cookie(`^NCI__SessionId=`, false) {
		return true
	}
	return false
}

func wafNetscaler(s *Sonda) bool {
	if s.Cabecalho(`Via`, `NS\-CACHE`, false) {
		return true
	}
	if s.Cookie(`^(ns_af=|citrix_ns_id|NSC_)`, false) {
		return true
	}
	if s.Conteudo(`(NS Transaction|AppFW Session) id`, true) {
		return true
	}
	if s.Conteudo(`Violation Category.{0,5}?APPFW_`, true) {
		return true
	}
	if s.Conteudo(`Citrix\|NetScaler`, true) {
		return true
	}
	if s.Cabecalho(`Cneonction`, `^(keep alive|close)`, true) {
		return true
	}
	if s.Cabecalho(`nnCoection`, `^(keep alive|close)`, true) {
		return true
	}
	return false
}

func wafNevisproxy(s *Sonda) bool {
	if s.Cookie(`^Navajo`, false) {
		return true
	}
	if s.Cookie(`^NP_ID`, false) {
		return true
	}
	return false
}

func wafNewdefend(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Newdefend`, false) {
		return true
	}
	if s.Conteudo(`www\.newdefend\.com/feedback`, true) {
		return true
	}
	if s.Conteudo(`/nd\-block/`, true) {
		return true
	}
	return false
}

func wafNexusguard(s *Sonda) bool {
	if s.Conteudo(`Powered by Nexusguard`, true) {
		return true
	}
	if s.Conteudo(`nexusguard\.com/wafpage/.+#\d{3};`, true) {
		return true
	}
	return false
}

func wafNinja(s *Sonda) bool {
	if !(s.Conteudo(`<title>NinjaFirewall.{0,10}?\d{3}.forbidden`, true)) {
		return false
	}
	if !(s.Conteudo(`For security reasons?.{0,10}?it was blocked and logged`, true)) {
		return false
	}
	return true
}

func wafNsfocus(s *Sonda) bool {
	if s.Cabecalho(`Server`, `NSFocus`, false) {
		return true
	}
	return false
}

func wafNullddos(s *Sonda) bool {
	if s.Cabecalho(`Server`, `NullDDoS(.System)?`, false) {
		return true
	}
	return false
}

func wafOnmessage(s *Sonda) bool {
	if s.Cabecalho(`X-Engine`, `onMessage Shield`, false) {
		return true
	}
	if s.Conteudo(`Blackbaud K\-12 conducts routine maintenance`, true) {
		return true
	}
	if s.Conteudo(`onMessage SHEILD`, true) {
		return true
	}
	if s.Conteudo(`maintenance\.blackbaud\.com`, true) {
		return true
	}
	if s.Conteudo(`status\.blackbaud\.com`, true) {
		return true
	}
	return false
}

func wafOpenresty(s *Sonda) bool {
	if wafOpenresty_check_schema_01(s) {
		return true
	}
	if wafOpenresty_check_schema_02(s) {
		return true
	}
	return false
}

func wafOpenresty_check_schema_01(s *Sonda) bool {
	if !(s.Cabecalho(`Server`, `^openresty/[0-9\.]+?`, false)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafOpenresty_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`openresty/[0-9\.]+?`, true)) {
		return false
	}
	if !(s.Status(406, true)) {
		return false
	}
	return true
}

func wafOraclecloud(s *Sonda) bool {
	if s.Conteudo(`<title>fw_error_www`, true) {
		return true
	}
	if s.Conteudo(`src=\"/oralogo_small\.gif\"`, true) {
		return true
	}
	if s.Conteudo(`www\.oracleimg\.com/us/assets/metrics/ora_ocom\.js`, true) {
		return true
	}
	return false
}

func wafPaloalto(s *Sonda) bool {
	if s.Conteudo(`Download of virus.spyware blocked`, true) {
		return true
	}
	if s.Conteudo(`Palo Alto Next Generation Security Platform`, true) {
		return true
	}
	return false
}

func wafPanyun360(s *Sonda) bool {
	if s.Cabecalho(`Server`, `panyun`, false) {
		return true
	}
	if s.Cabecalho(`X-Panyun-Request-ID`, `.+?`, true) {
		return true
	}
	if s.Cabecalho(`X-Panyun-Error-Reason`, `.+?`, true) {
		return true
	}
	if s.Cabecalho(`X-Panyun-Error-Step`, `.+?`, true) {
		return true
	}
	return false
}

func wafPentawaf(s *Sonda) bool {
	if s.Cabecalho(`Server`, `PentaWaf(/[0-9\.]+)?`, false) {
		return true
	}
	if s.Conteudo(`Penta.?Waf/[0-9\.]+?.server`, true) {
		return true
	}
	return false
}

func wafPerimeterx(s *Sonda) bool {
	if s.Conteudo(`www\.perimeterx\.(com|net)/whywasiblocked`, true) {
		return true
	}
	if s.Conteudo(`client\.perimeterx\.(net|com)`, true) {
		return true
	}
	if s.Conteudo(`denied because we believe you are using automation tools`, true) {
		return true
	}
	return false
}

func wafPksec(s *Sonda) bool {
	if wafPksec_check_schema_01(s) {
		return true
	}
	if wafPksec_check_schema_02(s) {
		return true
	}
	return false
}

func wafPksec_check_schema_01(s *Sonda) bool {
	if s.Conteudo(`pk.?Security.?Module`, true) {
		return true
	}
	if s.Conteudo(`Security.Alert`, true) {
		return true
	}
	return false
}

func wafPksec_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`As this could be a potential hack attack`, true)) {
		return false
	}
	if !(s.Conteudo(`A safety critical (call|request) was (detected|discovered) and blocked`, true)) {
		return false
	}
	if !(s.Conteudo(`maximum number of reloads per minute and prevented access`, true)) {
		return false
	}
	return true
}

func wafPowercdn(s *Sonda) bool {
	if s.Cabecalho(`Via`, `(.*)?powercdn.com(.*)?`, false) {
		return true
	}
	if s.Cabecalho(`X-Cache`, `(.*)?powercdn.com(.*)?`, false) {
		return true
	}
	if s.Cabecalho(`X-CDN`, `PowerCDN`, false) {
		return true
	}
	return false
}

func wafProfense(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Profense`, false) {
		return true
	}
	if s.Cookie(`^PLBSID=`, false) {
		return true
	}
	return false
}

func wafPtaf(s *Sonda) bool {
	if !(s.Conteudo(`<h1.{0,10}?Forbidden`, true)) {
		return false
	}
	if !(s.Conteudo(`<pre>Request.ID:.{0,10}?\d{4}\-(\d{2})+.{0,35}?pre>`, true)) {
		return false
	}
	return true
}

func wafPuhui(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Puhui[\-_]?WAF`, false) {
		return true
	}
	return false
}

func wafQcloud(s *Sonda) bool {
	if !(s.Conteudo(`腾讯云Web应用防火墙`, true)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafQiniu(s *Sonda) bool {
	if s.Cabecalho(`X-Qiniu-CDN`, `\d+?`, false) {
		return true
	}
	return false
}

func wafQrator(s *Sonda) bool {
	if s.Cabecalho(`Server`, `QRATOR`, false) {
		return true
	}
	return false
}

func wafRadware(s *Sonda) bool {
	if wafRadware_check_schema_01(s) {
		return true
	}
	if wafRadware_check_schema_02(s) {
		return true
	}
	return false
}

func wafRadware_check_schema_01(s *Sonda) bool {
	if s.Conteudo(`CloudWebSec\.radware\.com`, true) {
		return true
	}
	if s.Cabecalho(`X-SL-CompState`, `.+`, false) {
		return true
	}
	return false
}

func wafRadware_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`because we have detected unauthorized activity`, true)) {
		return false
	}
	if !(s.Conteudo(`<title>Unauthorized Request Blocked`, true)) {
		return false
	}
	if !(s.Conteudo(`if you believe that there has been some mistake`, true)) {
		return false
	}
	if !(s.Conteudo(`\?Subject=Security Page.{0,10}?Case Number`, true)) {
		return false
	}
	return true
}

func wafReblaze(s *Sonda) bool {
	if wafReblaze_check_schema_01(s) {
		return true
	}
	if wafReblaze_check_schema_02(s) {
		return true
	}
	return false
}

func wafReblaze_check_schema_01(s *Sonda) bool {
	if s.Cookie(`^rbzid`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `Reblaze Secure Web Gateway`, false) {
		return true
	}
	return false
}

func wafReblaze_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`current session has been terminated`, true)) {
		return false
	}
	if !(s.Conteudo(`do not hesitate to contact us`, true)) {
		return false
	}
	if !(s.Conteudo(`access denied \(\d{3}\)`, true)) {
		return false
	}
	return true
}

func wafReflected(s *Sonda) bool {
	if (s.Conteudo(`<img class="logo loader" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAbgAAABHCAIAAAD6G8WcAAAAGXRFWHRTb2Z0d2FyZQBBZG9iZSBJbWFnZVJlYWR5ccllPAAAAyRpVFh0WE1MOmNvbS5hZG9iZS54bXAAAAAAADw`, true)) && (s.Status(403, true)) && (s.Conteudo(`content="Request is denied"`, true)) && (s.Conteudo(`<title>Forbidden</title>`, true)) {
		return true
	}
	return false
}

func wafRsfirewall(s *Sonda) bool {
	if s.Conteudo(`com_rsfirewall_(\d{3}_forbidden|event)?`, true) {
		return true
	}
	return false
}

func wafRvmode(s *Sonda) bool {
	if s.Conteudo(`Request Validation has detected a potentially dangerous client input`, true) {
		return true
	}
	if s.Conteudo(`ASP\.NET has detected data in the request`, true) {
		return true
	}
	if s.Conteudo(`HttpRequestValidationException`, true) {
		return true
	}
	return false
}

func wafSabre(s *Sonda) bool {
	if s.Conteudo(`dxsupport\.sabre\.com`, true) {
		return true
	}
	if wafSabre_check_schema_01(s) {
		return true
	}
	return false
}

func wafSabre_check_schema_01(s *Sonda) bool {
	if !(s.Conteudo(`<title>Application Firewall Error`, true)) {
		return false
	}
	if !(s.Conteudo(`add some important details to the email for us to investigate`, true)) {
		return false
	}
	return true
}

func wafSafe3(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Safe3 Web Firewall`, false) {
		return true
	}
	if s.Cabecalho(`X-Powered-By`, `Safe3WAF/[\.0-9]+?`, false) {
		return true
	}
	if s.Conteudo(`Safe3waf/[0-9\.]+?`, true) {
		return true
	}
	return false
}

func wafSafedog(s *Sonda) bool {
	if s.Cookie(`^safedog\-flow\-item=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `Safedog`, false) {
		return true
	}
	if s.Conteudo(`safedogsite/broswer_logo\.jpg`, true) {
		return true
	}
	if s.Conteudo(`404\.safedog\.cn/sitedog_stat.html`, true) {
		return true
	}
	if s.Conteudo(`404\.safedog\.cn/images/safedogsite/head\.png`, true) {
		return true
	}
	return false
}

func wafSafeline(s *Sonda) bool {
	if s.Conteudo(`safeline|<!\-\-\sevent id:`, true) {
		return true
	}
	return false
}

func wafScutum(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Scutum`, false) {
		return true
	}
	return false
}

func wafSecking(s *Sonda) bool {
	if s.Cabecalho(`Server`, `secking(.?waf)?`, false) {
		return true
	}
	return false
}

func wafSecupress(s *Sonda) bool {
	if s.Conteudo(`<(title|h\d{1})>SecuPress`, true) {
		return true
	}
	return false
}

func wafSecureentry(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Secure Entry Server`, false) {
		return true
	}
	return false
}

func wafSecureiis(s *Sonda) bool {
	if s.Conteudo(`SecureIIS is an internet security application`, true) {
		return true
	}
	if s.Conteudo(`Download SecureIIS Personal Edition`, true) {
		return true
	}
	if s.Conteudo(`https?://www\.eeye\.com/Secure\-?IIS`, true) {
		return true
	}
	return false
}

func wafSecuresphere(s *Sonda) bool {
	if !(s.Conteudo(`<(title|h2)>Error`, true)) {
		return false
	}
	if !(s.Conteudo(`The incident ID is`, true)) {
		return false
	}
	if !(s.Conteudo(`This page can't be displayed`, true)) {
		return false
	}
	if !(s.Conteudo(`Contact support for additional information`, true)) {
		return false
	}
	return true
}

func wafSenginx(s *Sonda) bool {
	if s.Conteudo(`SENGINX\-ROBOT\-MITIGATION`, true) {
		return true
	}
	return false
}

func wafServerdefender(s *Sonda) bool {
	if s.Cabecalho(`X-Pint`, `p(ort\-)?80`, false) {
		return true
	}
	return false
}

func wafShadowd(s *Sonda) bool {
	if !(s.Conteudo(`<h\d{1}>\d{3}.forbidden<.h\d{1}>`, true)) {
		return false
	}
	if !(s.Conteudo(`request forbidden by administrative rules`, true)) {
		return false
	}
	return true
}

func wafShieldon(s *Sonda) bool {
	if wafShieldon_check_schema_01(s) {
		return true
	}
	if wafShieldon_check_schema_02(s) {
		return true
	}
	if wafShieldon_check_schema_03(s) {
		return true
	}
	if s.Cabecalho(`[Xx]-[Pp]rotected-[Bb]y`, `shieldon.io`, false) {
		return true
	}
	return false
}

func wafShieldon_check_schema_01(s *Sonda) bool {
	if !(s.Conteudo(`Please solve CAPTCHA`, true)) {
		return false
	}
	if !(s.Conteudo(`shieldon_captcha`, true)) {
		return false
	}
	if !(s.Conteudo(`Unusual behavior detected`, true)) {
		return false
	}
	if !(s.Conteudo(`status-user-info`, true)) {
		return false
	}
	return true
}

func wafShieldon_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`Access denied`, true)) {
		return false
	}
	if !(s.Conteudo(`The IP address you are using has been blocked.`, true)) {
		return false
	}
	if !(s.Conteudo(`status-user-info`, true)) {
		return false
	}
	return true
}

func wafShieldon_check_schema_03(s *Sonda) bool {
	if !(s.Conteudo(`Please line up`, true)) {
		return false
	}
	if !(s.Conteudo(`This page is limiting the number of people online. Please wait a moment.`, true)) {
		return false
	}
	return true
}

func wafShieldsecurity(s *Sonda) bool {
	if s.Conteudo(`You were blocked by the Shield`, true) {
		return true
	}
	if s.Conteudo(`remaining transgression\(s\) against this site`, true) {
		return true
	}
	if s.Conteudo(`Something in the URL.{0,5}?Form or Cookie data wasn\'t appropriate`, true) {
		return true
	}
	return false
}

func wafSiteground(s *Sonda) bool {
	if s.Conteudo(`Our system thinks you might be a robot!`, true) {
		return true
	}
	if s.Conteudo(`access is restricted due to a security rule`, true) {
		return true
	}
	return false
}

func wafSiteguard(s *Sonda) bool {
	if s.Conteudo(`Powered by SiteGuard`, true) {
		return true
	}
	if s.Conteudo(`The server refuse to browse the page`, true) {
		return true
	}
	return false
}

func wafSitelock(s *Sonda) bool {
	if s.Conteudo(`SiteLock will remember you`, true) {
		return true
	}
	if s.Conteudo(`Sitelock is leader in Business Website Security Services`, true) {
		return true
	}
	if s.Conteudo(`sitelock[_\-]shield([_\-]logo|[\-_]badge)?`, true) {
		return true
	}
	if s.Conteudo(`SiteLock incident ID`, true) {
		return true
	}
	return false
}

func wafSonicwall(s *Sonda) bool {
	if s.Cabecalho(`Server`, `SonicWALL`, false) {
		return true
	}
	if s.Conteudo(`<(title|h\d{1})>Web Site Blocked`, true) {
		return true
	}
	if s.Conteudo(`\+?nsa_banner`, true) {
		return true
	}
	return false
}

func wafSophos(s *Sonda) bool {
	if wafSophos_check_schema_01(s) {
		return true
	}
	if wafSophos_check_schema_02(s) {
		return true
	}
	return false
}

func wafSophos_check_schema_01(s *Sonda) bool {
	if s.Conteudo(`www\.sophos\.com`, true) {
		return true
	}
	if s.Conteudo(`Powered by.?(Sophos)? UTM Web Protection`, true) {
		return true
	}
	return false
}

func wafSophos_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`<title>Access to the requested URL was blocked`, true)) {
		return false
	}
	if !(s.Conteudo(`Access to the requested URL was blocked`, true)) {
		return false
	}
	if !(s.Conteudo(`incident was logged with the following log identifier`, true)) {
		return false
	}
	if !(s.Conteudo(`Inbound Lab-A Score exceeded`, true)) {
		return false
	}
	if !(s.Conteudo(`Your cache administrator is`, true)) {
		return false
	}
	return true
}

func wafSquarespace(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Squarespace`, false) {
		return true
	}
	if s.Cookie(`^SS_ANALYTICS_ID=`, false) {
		return true
	}
	if s.Cookie(`^SS_MATTR=`, false) {
		return true
	}
	if s.Cookie(`^SS_MID=`, false) {
		return true
	}
	if s.Cookie(`SS_CVT=`, false) {
		return true
	}
	if s.Conteudo(`status\.squarespace\.com`, true) {
		return true
	}
	if s.Conteudo(`BRICK\-\d{2}`, true) {
		return true
	}
	return false
}

func wafSquidproxy(s *Sonda) bool {
	if !(s.Cabecalho(`Server`, `squid(/[0-9\.]+)?`, false)) {
		return false
	}
	if !(s.Conteudo(`Access control configuration prevents your request`, true)) {
		return false
	}
	return true
}

func wafStackpath(s *Sonda) bool {
	if wafStackpath_check_schema_01(s) {
		return true
	}
	if wafStackpath_check_schema_02(s) {
		return true
	}
	return false
}

func wafStackpath_check_schema_01(s *Sonda) bool {
	if s.Conteudo(`<title>StackPath[^<]+</title>`, true) {
		return true
	}
	if s.Conteudo(`Protected by <a href="https?:\/\/(?:www\.)?stackpath\.com\/"[^>]+>StackPath`, true) {
		return true
	}
	return false
}

func wafStackpath_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`is using a security service for protection against online attacks`, true)) {
		return false
	}
	if !(s.Conteudo(`An action has triggered the service and blocked your request`, true)) {
		return false
	}
	return true
}

func wafSucuri(s *Sonda) bool {
	if s.Cabecalho(`X-Sucuri-ID`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`X-Sucuri-Cache`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `Sucuri(\-Cloudproxy)?`, false) {
		return true
	}
	if s.Cabecalho(`X-Sucuri-Block`, `.+?`, true) {
		return true
	}
	if s.Conteudo(`Access Denied.{0,6}?Sucuri Website Firewall`, true) {
		return true
	}
	if s.Conteudo(`<title>Sucuri WebSite Firewall.{0,6}?(CloudProxy)?.{0,6}?Access Denied`, true) {
		return true
	}
	if s.Conteudo(`sucuri\.net/privacy\-policy`, true) {
		return true
	}
	if s.Conteudo(`cdn\.sucuri\.net/sucuri[-_]firewall[-_]block\.css`, true) {
		return true
	}
	if s.Conteudo(`cloudproxy@sucuri\.net`, true) {
		return true
	}
	return false
}

func wafTencent(s *Sonda) bool {
	if s.Conteudo(`waf\.tencent\-?cloud\.com/`, true) {
		return true
	}
	if s.Conteudo(`window\.location\.href.{1,3}?https?://waf.tencent(?:-?cloud)?.com/(?:403|501)page\.html`, true) {
		return true
	}
	return false
}

func wafTeros(s *Sonda) bool {
	if s.Cookie(`^st8id=`, false) {
		return true
	}
	return false
}

func wafThreatx(s *Sonda) bool {
	if (s.Cabecalho(`X-Request-Id`, `.*`, false)) && (s.Conteudo(`^Forbidden - ID: ([a-fA-F0-9]{32})$`, true)) && (s.Status(403, true)) {
		return true
	}
	return false
}

func wafTransip(s *Sonda) bool {
	if s.Cabecalho(`X-TransIP-Backend`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`X-TransIP-Balancer`, `.+`, false) {
		return true
	}
	return false
}

func wafUewaf(s *Sonda) bool {
	if s.Cabecalho(`Server`, `uewaf(/[0-9\.]+)?`, false) {
		return true
	}
	if s.Conteudo(`/uewaf_deny_pages/default/img/`, true) {
		return true
	}
	if s.Conteudo(`ucloud\.cn`, true) {
		return true
	}
	return false
}

func wafUrlmaster(s *Sonda) bool {
	if wafUrlmaster_check_schema_01(s) {
		return true
	}
	if wafUrlmaster_check_schema_02(s) {
		return true
	}
	return false
}

func wafUrlmaster_check_schema_01(s *Sonda) bool {
	if s.Cabecalho(`X-UrlMaster-Debug`, `.+`, false) {
		return true
	}
	if s.Cabecalho(`X-UrlMaster-Ex`, `.+`, false) {
		return true
	}
	return false
}

func wafUrlmaster_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`Ur[li]RewriteModule`, true)) {
		return false
	}
	if !(s.Conteudo(`SecurityCheck`, true)) {
		return false
	}
	return true
}

func wafUrlscan(s *Sonda) bool {
	if s.Conteudo(`Rejected[-_]By[_-]UrlScan`, true) {
		return true
	}
	if s.Conteudo(`A custom filter or module.{0,4}?such as URLScan`, true) {
		return true
	}
	return false
}

func wafVariti(s *Sonda) bool {
	if s.Cabecalho(`Server`, `Variti(?:\/[a-z0-9\.\-]+)?`, false) {
		return true
	}
	return false
}

func wafVarnish(s *Sonda) bool {
	if s.Conteudo(`Request rejected by xVarnish\-WAF`, true) {
		return true
	}
	return false
}

func wafVercel(s *Sonda) bool {
	if s.Conteudo(`<title>Vercel Security Checkpoint</title>`, true) {
		return true
	}
	if s.Conteudo(`/vercel/security/`, true) {
		return true
	}
	return false
}

func wafViettel(s *Sonda) bool {
	if s.Conteudo(`Access Denied.{0,10}?Viettel WAF`, true) {
		return true
	}
	if s.Conteudo(`cloudrity\.com\.(vn)?/`, true) {
		return true
	}
	if s.Conteudo(`Viettel WAF System`, true) {
		return true
	}
	return false
}

func wafVirusdie(s *Sonda) bool {
	if s.Conteudo(`cdn\.virusdie\.ru/splash/firewallstop\.png`, true) {
		return true
	}
	if s.Conteudo(`copy.{0,10}?Virusdie\.ru`, true) {
		return true
	}
	return false
}

func wafWallarm(s *Sonda) bool {
	if s.Cabecalho(`Server`, `nginx[\-_]wallarm`, false) {
		return true
	}
	return false
}

func wafWatchguard(s *Sonda) bool {
	if s.Cabecalho(`Server`, `WatchGuard`, false) {
		return true
	}
	if s.Conteudo(`Request denied by WatchGuard Firewall`, true) {
		return true
	}
	if s.Conteudo(`WatchGuard Technologies Inc\.`, true) {
		return true
	}
	return false
}

func wafWebarx(s *Sonda) bool {
	if s.Conteudo(`WebARX.{0,10}?Web Application Firewall`, true) {
		return true
	}
	if s.Conteudo(`www\.webarxsecurity\.com`, true) {
		return true
	}
	if s.Conteudo(`/wp\-content/plugins/webarx/includes/`, true) {
		return true
	}
	return false
}

func wafWebknight(s *Sonda) bool {
	if wafWebknight_check_schema_01(s) {
		return true
	}
	if wafWebknight_check_schema_02(s) {
		return true
	}
	if wafWebknight_check_schema_03(s) {
		return true
	}
	return false
}

func wafWebknight_check_schema_01(s *Sonda) bool {
	if !(s.Status(999, true)) {
		return false
	}
	if !(s.Razao(`No Hacking`, true)) {
		return false
	}
	return true
}

func wafWebknight_check_schema_02(s *Sonda) bool {
	if !(s.Status(404, true)) {
		return false
	}
	if !(s.Razao(`Hack Not Found`, true)) {
		return false
	}
	return true
}

func wafWebknight_check_schema_03(s *Sonda) bool {
	if s.Conteudo(`WebKnight Application Firewall Alert`, true) {
		return true
	}
	if s.Conteudo(`What is webknight\?`, true) {
		return true
	}
	if s.Conteudo(`AQTRONIX WebKnight is an application firewall`, true) {
		return true
	}
	if s.Conteudo(`WebKnight will take over and protect`, true) {
		return true
	}
	if s.Conteudo(`aqtronix\.com/WebKnight`, true) {
		return true
	}
	if s.Conteudo(`AQTRONIX.{0,10}?WebKnight`, true) {
		return true
	}
	return false
}

func wafWebland(s *Sonda) bool {
	if s.Cabecalho(`Server`, `protected by webland`, false) {
		return true
	}
	return false
}

func wafWebray(s *Sonda) bool {
	if s.Cabecalho(`Server`, `WebRay\-WAF`, false) {
		return true
	}
	if s.Cabecalho(`DrivedBy`, `RaySrv.RayEng/[0-9\.]+?`, false) {
		return true
	}
	return false
}

func wafWebseal(s *Sonda) bool {
	if s.Cabecalho(`Server`, `WebSEAL`, false) {
		return true
	}
	if s.Conteudo(`This is a WebSEAL error message template file`, true) {
		return true
	}
	if s.Conteudo(`WebSEAL server received an invalid HTTP request`, true) {
		return true
	}
	return false
}

func wafWebtotem(s *Sonda) bool {
	if s.Conteudo(`The current request was blocked.{0,8}?>WebTotem`, true) {
		return true
	}
	return false
}

func wafWest263cdn(s *Sonda) bool {
	if s.Cabecalho(`X-Cache`, `WS?T263CDN`, false) {
		return true
	}
	return false
}

func wafWordfence(s *Sonda) bool {
	if s.Cabecalho(`Server`, `wf[_\-]?WAF`, false) {
		return true
	}
	if s.Conteudo(`Generated by Wordfence`, true) {
		return true
	}
	if s.Conteudo(`broke one of (the )?Wordfence (advanced )?blocking rules`, true) {
		return true
	}
	if s.Conteudo(`/plugins/wordfence`, true) {
		return true
	}
	return false
}

func wafWpmudev(s *Sonda) bool {
	if wafWpmudev_check_schema_01(s) {
		return true
	}
	if wafWpmudev_check_schema_02(s) {
		return true
	}
	return false
}

func wafWpmudev_check_schema_01(s *Sonda) bool {
	if !(s.Conteudo(`href="http(s)?.\/\/wpmudev.com\/.{0,15}?`, true)) {
		return false
	}
	if !(s.Conteudo(`Click on the Logs tab, then the WAF Log.`, true)) {
		return false
	}
	if !(s.Conteudo(`Choose your site from the list`, true)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafWpmudev_check_schema_02(s *Sonda) bool {
	if !(s.Conteudo(`<h1>Whoops, this request has been blocked!`, true)) {
		return false
	}
	if !(s.Conteudo(`This request has been deemed suspicious`, true)) {
		return false
	}
	if !(s.Conteudo(`possible attack on our servers.`, true)) {
		return false
	}
	if !(s.Status(403, true)) {
		return false
	}
	return true
}

func wafWts(s *Sonda) bool {
	if s.Cabecalho(`Server`, `wts/[0-9\.]+?`, false) {
		return true
	}
	if s.Conteudo(`<(title|h\d{1})>WTS\-WAF`, true) {
		return true
	}
	return false
}

func wafWzb360(s *Sonda) bool {
	if s.Cabecalho(`Server`, `qianxin\-waf`, false) {
		return true
	}
	if s.Cabecalho(`WZWS-Ray`, `.+?`, false) {
		return true
	}
	if s.Cabecalho(`X-Powered-By-360WZB`, `.+?`, false) {
		return true
	}
	if s.Conteudo(`wzws\-waf\-cgi/`, true) {
		return true
	}
	if s.Conteudo(`wangshan\.360\.cn`, true) {
		return true
	}
	if s.Status(493, true) {
		return true
	}
	return false
}

func wafXlabssecuritywaf(s *Sonda) bool {
	if s.Cabecalho(`X-CDN`, `XLabs Security`, false) {
		return true
	}
	if s.Cabecalho(`Secured`, `^By XLabs Security`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `XLabs[-_]?.?WAF`, true) {
		return true
	}
	return false
}

func wafXuanwudun(s *Sonda) bool {
	if s.Conteudo(`admin\.dbappwaf\.cn/(index\.php/Admin/ClientMisinform/)?`, true) {
		return true
	}
	if s.Conteudo(`class=.(db[\-_]?)?waf(.)?([\-_]?row)?>`, true) {
		return true
	}
	return false
}

func wafYundun(s *Sonda) bool {
	if s.Cabecalho(`Server`, `YUNDUN`, false) {
		return true
	}
	if s.Cabecalho(`X-Cache`, `YUNDUN`, false) {
		return true
	}
	if s.Cookie(`^yd_cookie=`, false) {
		return true
	}
	if s.Conteudo(`Blocked by YUNDUN Cloud WAF`, true) {
		return true
	}
	if s.Conteudo(`yundun\.com/yd[-_]http[_-]error/`, true) {
		return true
	}
	if s.Conteudo(`www\.yundun\.com/(static/js/fingerprint\d{1}?\.js)?`, true) {
		return true
	}
	return false
}

func wafYunsuo(s *Sonda) bool {
	if s.Cookie(`^yunsuo_session=`, false) {
		return true
	}
	if s.Conteudo(`class=\"yunsuologo\"`, true) {
		return true
	}
	return false
}

func wafYxlink(s *Sonda) bool {
	if s.Cookie(`^yx_ci_session=`, false) {
		return true
	}
	if s.Cookie(`^yx_language=`, false) {
		return true
	}
	if s.Cabecalho(`Server`, `Yxlink([\-_]?WAF)?`, false) {
		return true
	}
	return false
}

func wafZenedge(s *Sonda) bool {
	if s.Cabecalho(`Server`, `ZENEDGE`, false) {
		return true
	}
	if s.Cabecalho(`X-Zen-Fury`, `.+?`, false) {
		return true
	}
	if s.Conteudo(`/__zenedge/`, true) {
		return true
	}
	return false
}

func wafZscaler(s *Sonda) bool {
	if s.Cabecalho(`Server`, `ZScaler`, false) {
		return true
	}
	if s.Conteudo(`Access Denied.{0,10}?Accenture Policy`, true) {
		return true
	}
	if s.Conteudo(`policies\.accenture\.com`, true) {
		return true
	}
	if s.Conteudo(`login\.zscloud\.net/img_logo_new1\.png`, true) {
		return true
	}
	if s.Conteudo(`Zscaler to protect you from internet threats`, true) {
		return true
	}
	if s.Conteudo(`Internet Security by ZScaler`, true) {
		return true
	}
	if s.Conteudo(`Accenture.{0,10}?webfilters indicate that the site likely contains`, true) {
		return true
	}
	return false
}

type Deteccao struct {
	Nome  string
	Testa func(*Sonda) bool
}

var Deteccoes = []Deteccao{
	{`360PanYun (360 Technologies)`, wafPanyun360},
	{`360WangZhanBao (360 Technologies)`, wafWzb360},
	{`ACE XML Gateway (Cisco)`, wafCiscoacexml},
	{`ASP.NET Generic (Microsoft)`, wafAspnetgen},
	{`ASPA Firewall (ASPA Engineering Co.)`, wafAspa},
	{`AWS Elastic Load Balancer (Amazon)`, wafAwswaf},
	{`AireeCDN (Airee)`, wafAiree},
	{`Airlock (Phion/Ergon)`, wafAirlock},
	{`Alert Logic (Alert Logic)`, wafAlertlogic},
	{`AliYunDun (Alibaba Cloud Computing)`, wafAliyundun},
	{`AnYu (AnYu Technologies)`, wafAnyu},
	{`Anquanbao (Anquanbao)`, wafAnquanbao},
	{`Anubis (Techaro)`, wafAnubis},
	{`AppWall (Radware)`, wafRadware},
	{`Approach (Approach)`, wafApproach},
	{`Armor Defense (Armor)`, wafArmor},
	{`ArvanCloud (ArvanCloud)`, wafArvancloud},
	{`Astra (Czar Securities)`, wafAstra},
	{`Azion Edge Firewall (Azion)`, wafAzion},
	{`Azure Application Gateway (Microsoft)`, wafApplicationgateway},
	{`Azure Front Door (Microsoft)`, wafFrontdoor},
	{`Baffin Bay (Mastercard)`, wafBaffinbay},
	{`BIG-IP AP Manager (F5 Networks)`, wafF5bigipapm},
	{`BIG-IP AppSec Manager (F5 Networks)`, wafF5bigipasm},
	{`BIG-IP Local Traffic Manager (F5 Networks)`, wafF5bigipltm},
	{`Barikode (Ethic Ninja)`, wafBarikode},
	{`Barracuda (Barracuda Networks)`, wafBarracuda},
	{`Bekchy (Faydata Technologies Inc.)`, wafBekchy},
	{`Beluga CDN (Beluga)`, wafBeluga},
	{`BinarySec (BinarySec)`, wafBinarysec},
	{`BitNinja (BitNinja)`, wafBitninja},
	{`BlockDoS (BlockDoS)`, wafBlockdos},
	{`Bluedon (Bluedon IST)`, wafBluedon},
	{`BulletProof Security Pro (AITpro Security)`, wafBulletproof},
	{`CacheFly CDN (CacheFly)`, wafCachefly},
	{`CacheWall (Varnish)`, wafCachewall},
	{`CdnNS Application Gateway (CdnNs/WdidcNet)`, wafCdnns},
	{`ChinaCache Load Balancer (ChinaCache)`, wafChinacache},
	{`Chuang Yu Shield (Yunaq)`, wafChuangyu},
	{`Cloud Protector (Rohde & Schwarz CyberSecurity)`, wafCloudprotector},
	{`Cloudbric (Penta Security)`, wafCloudbric},
	{`Cloudflare (Cloudflare Inc.)`, wafCloudflare},
	{`Cloudfloor (Cloudfloor DNS)`, wafCloudfloordns},
	{`Cloudfront (Amazon)`, wafCloudfront},
	{`Comodo cWatch (Comodo CyberSecurity)`, wafComodo},
	{`CrawlProtect (Jean-Denis Brun)`, wafCrawlprotect},
	{`DDoS-GUARD (DDOS-GUARD CORP.)`, wafDdosguard},
	{`DOSarrest (DOSarrest Internet Security)`, wafDosarrest},
	{`DataPower (IBM)`, wafIbmdatapower},
	{`DenyALL (Rohde & Schwarz CyberSecurity)`, wafDenyall},
	{`Distil (Distil Networks)`, wafDistil},
	{`DotDefender (Applicure Technologies)`, wafDotdefender},
	{`DynamicWeb Injection Check (DynamicWeb)`, wafDynamicweb},
	{`Edgecast (Verizon Digital Media)`, wafEdgecast},
	{`Eisoo Cloud Firewall (Eisoo)`, wafEisoo},
	{`Envoy (EnvoyProxy)`, wafEnvoy},
	{`Expression Engine (EllisLab)`, wafExpressionengine},
	{`Fastly (Fastly CDN)`, wafFastly},
	{`FirePass (F5 Networks)`, wafF5firepass},
	{`FortiGate (Fortinet)`, wafFortigate},
	{`FortiGuard (Fortinet)`, wafFortiguard},
	{`FortiWeb (Fortinet)`, wafFortiweb},
	{`GoDaddy Website Protection (GoDaddy)`, wafGodaddy},
	{`Google Cloud App Armor (Google Cloud)`, wafGcparmor},
	{`Greywizard (Grey Wizard)`, wafGreywizard},
	{`Huawei Cloud Firewall (Huawei)`, wafHuaweicloud},
	{`HyperGuard (Art of Defense)`, wafHyperguard},
	{`ISA Server (Microsoft)`, wafIsaserver},
	{`Imunify360 (CloudLinux)`, wafImunify360},
	{`Incapsula (Imperva Inc.)`, wafIncapsula},
	{`IndusGuard (Indusface)`, wafIndusguard},
	{`Instart DX (Instart Logic)`, wafInstartdx},
	{`Janusec Application Gateway (Janusec)`, wafJanusec},
	{`Jiasule (Jiasule)`, wafJiasule},
	{`KS-WAF (KnownSec)`, wafKnownsec},
	{`Kemp LoadMaster (Progress Software)`, wafKemp},
	{`KeyCDN (KeyCDN)`, wafKeycdn},
	{`Kona SiteDefender (Akamai)`, wafKona},
	{`LimeLight CDN (LimeLight)`, wafLimelight},
	{`Link11 WAAP (Link11)`, wafLink11},
	{`LiteSpeed (LiteSpeed Technologies)`, wafLitespeed},
	{`Malcare (Inactiv)`, wafMalcare},
	{`MaxCDN (MaxCDN)`, wafMaxcdn},
	{`Mission Control Shield (Mission Control)`, wafMissioncontrol},
	{`ModSecurity (SpiderLabs)`, wafModsecurity},
	{`NAXSI (NBS Systems)`, wafNaxsi},
	{`NSFocus (NSFocus Global Inc.)`, wafNsfocus},
	{`Nemesida (PentestIt)`, wafNemesida},
	{`NetContinuum (Barracuda Networks)`, wafNetcontinuum},
	{`NetScaler AppFirewall (Citrix Systems)`, wafNetscaler},
	{`NevisProxy (AdNovum)`, wafNevisproxy},
	{`Newdefend (NewDefend)`, wafNewdefend},
	{`NexusGuard Firewall (NexusGuard)`, wafNexusguard},
	{`NinjaFirewall (NinTechNet)`, wafNinja},
	{`NullDDoS Protection (NullDDoS)`, wafNullddos},
	{`OnMessage Shield (BlackBaud)`, wafOnmessage},
	{`Open-Resty Lua Nginx (FLOSS)`, wafOpenresty},
	{`Oracle Cloud (Oracle)`, wafOraclecloud},
	{`PT Application Firewall (Positive Technologies)`, wafPtaf},
	{`Palo Alto Next Gen Firewall (Palo Alto Networks)`, wafPaloalto},
	{`PentaWAF (Global Network Services)`, wafPentawaf},
	{`PerimeterX (PerimeterX)`, wafPerimeterx},
	{`PowerCDN (PowerCDN)`, wafPowercdn},
	{`Profense (ArmorLogic)`, wafProfense},
	{`Puhui (Puhui)`, wafPuhui},
	{`Qcloud (Tencent Cloud)`, wafQcloud},
	{`Qiniu (Qiniu CDN)`, wafQiniu},
	{`Qrator (Qrator)`, wafQrator},
	{`RSFirewall (RSJoomla!)`, wafRsfirewall},
	{`RayWAF (WebRay Solutions)`, wafWebray},
	{`Reblaze (Reblaze)`, wafReblaze},
	{`Reflected Networks (Reflected Networks)`, wafReflected},
	{`RequestValidationMode (Microsoft)`, wafRvmode},
	{`SEnginx (Neusoft)`, wafSenginx},
	{`Sabre Firewall (Sabre)`, wafSabre},
	{`Safe3 Web Firewall (Safe3)`, wafSafe3},
	{`Safedog (SafeDog)`, wafSafedog},
	{`Safeline (Chaitin Tech.)`, wafSafeline},
	{`Scutum (Secure Sky Technology Inc.)`, wafScutum},
	{`SecKing (SecKing)`, wafSecking},
	{`SecuPress WP Security (SecuPress)`, wafSecupress},
	{`Secure Entry (United Security Providers)`, wafSecureentry},
	{`SecureSphere (Imperva Inc.)`, wafSecuresphere},
	{`ServerDefender VP (Port80 Software)`, wafServerdefender},
	{`Shadow Daemon (Zecure)`, wafShadowd},
	{`Shield Security (One Dollar Plugin)`, wafShieldsecurity},
	{`Shieldon Firewall (Shieldon.io)`, wafShieldon},
	{`SiteGround (SiteGround)`, wafSiteground},
	{`SiteGuard (EG Secure Solutions Inc.)`, wafSiteguard},
	{`Sitelock (TrueShield)`, wafSitelock},
	{`SonicWall (Dell)`, wafSonicwall},
	{`Squarespace (Squarespace)`, wafSquarespace},
	{`SquidProxy IDS (SquidProxy)`, wafSquidproxy},
	{`StackPath (StackPath)`, wafStackpath},
	{`Sucuri CloudProxy (Sucuri Inc.)`, wafSucuri},
	{`Tencent Cloud Firewall (Tencent Technologies)`, wafTencent},
	{`Teros (Citrix Systems)`, wafTeros},
	{`ThreatX (A10 Networks)`, wafThreatx},
	{`Trafficshield (F5 Networks)`, wafF5trafficshield},
	{`TransIP Web Firewall (TransIP)`, wafTransip},
	{`UEWaf (UCloud)`, wafUewaf},
	{`URLMaster SecurityCheck (iFinity/DotNetNuke)`, wafUrlmaster},
	{`URLScan (Microsoft)`, wafUrlscan},
	{`UTM Web Protection (Sophos)`, wafSophos},
	{`Variti (Variti)`, wafVariti},
	{`Varnish (OWASP)`, wafVarnish},
	{`Vercel WAF (Vercel)`, wafVercel},
	{`Viettel (Cloudrity)`, wafViettel},
	{`VirusDie (VirusDie LLC)`, wafVirusdie},
	{`WP Cerber Security (Cerber Tech)`, wafCerber},
	{`WTS-WAF (WTS)`, wafWts},
	{`Wallarm (Wallarm Inc.)`, wafWallarm},
	{`WatchGuard (WatchGuard Technologies)`, wafWatchguard},
	{`WebARX (WebARX Security Solutions)`, wafWebarx},
	{`WebKnight (AQTRONIX)`, wafWebknight},
	{`WebLand (WebLand)`, wafWebland},
	{`WebSEAL (IBM)`, wafWebseal},
	{`WebTotem (WebTotem)`, wafWebtotem},
	{`West263 CDN (West263CDN)`, wafWest263cdn},
	{`Wordfence (Defiant)`, wafWordfence},
	{`XLabs Security WAF (XLabs)`, wafXlabssecuritywaf},
	{`Xuanwudun (Xuanwudun)`, wafXuanwudun},
	{`YXLink (YxLink Technologies)`, wafYxlink},
	{`Yundun (Yundun)`, wafYundun},
	{`Yunjiasu (Baidu Cloud Computing)`, wafBaidu},
	{`Yunsuo (Yunsuo)`, wafYunsuo},
	{`ZScaler (Accenture)`, wafZscaler},
	{`Zenedge (Zenedge)`, wafZenedge},
	{`aeSecure (aeSecure)`, wafAesecure},
	{`eEye SecureIIS (BeyondTrust)`, wafSecureiis},
	{`pkSecurity IDS (pkSec)`, wafPksec},
	{`wpmudev WAF (Incsub)`, wafWpmudev},
}
