# سجل القرارات المعمارية (ADRs)

القرارات 0001–0004 موجودة في `docs/adr/` منذ v0.1.0 وتبقى كما هي (لم تُنقل ولم تُعدّل). القرارات الجديدة تبدأ من 0005 هنا. لا يُحذف ADR؛ يُستبدل بـADR جديد يذكر `Supersedes`.

| ADR | العنوان | الحالة |
|---|---|---|
| [0001](../docs/adr/0001-language-python-stdlib.md) | نواة Python بلا اعتماديات | PROPOSED (v0.1.0) — مُعدَّل جزئياً بـ0006 للطبقة الموزعة |
| [0002](../docs/adr/0002-registry-at-scale.md) | سجل قدرات واسع | PROPOSED (v0.1.0) |
| [0003](../docs/adr/0003-virtual-agents.md) | الوكلاء الافتراضيون | PROPOSED (v0.1.0) |
| [0004](../docs/adr/0004-isolation.md) | عزل تنفيذ الأدوات | PROPOSED (v0.1.0) — مكمَّل بـ0014 |
| [0005](ADR-0005-roadmap-cycle-resolution.md) | حل دورات تبعية خارطة الطريق | ACCEPTED (تنفيذي) |
| [0006](ADR-0006-authoritative-state-store.md) | مخزن الحالة المرجعي | ACCEPTED (تنفيذي) |
| [0007](ADR-0007-control-plane-coordination.md) | تنسيق نسخ Control Plane: أقسام وleases وfencing | ACCEPTED (تنفيذي) |
| [0008](ADR-0008-messaging-outbox.md) | الرسائل: Outbox/Inbox داخل القاعدة | ACCEPTED (تنفيذي) |
| [0009](ADR-0009-worker-protocol-identity.md) | بروتوكول العامل وهويته | ACCEPTED (تنفيذي) |
| [0010](ADR-0010-ot-safety-boundary.md) | حدود أمان OT | ACCEPTED (إلزامي) |
| [0011](ADR-0011-hybrid-planner.md) | المخطط الهجين | ACCEPTED (تنفيذي) |
| [0012](ADR-0012-observability.md) | الرصد والتتبع | ACCEPTED (تنفيذي) |
| [0013](ADR-0013-admin-ui.md) | واجهة الإدارة | ACCEPTED (تنفيذي) |
| [0014](ADR-0014-untrusted-execution-isolation.md) | عزل التنفيذ غير الموثوق | ACCEPTED (تنفيذي) |
| [0015](ADR-0015-enterprise-domain-model.md) | نموذج المجال المؤسسي والصناعي | ACCEPTED (تنفيذي) |
| [0016](ADR-0016-secrets-and-label-authority.md) | رفض الأسرار المضمنة وسلطة وسوم العقد | ACCEPTED (تنفيذي) |
| [0017](ADR-0017-ot-gateway-grants-twin.md) | تنفيذ بوابة OT: منح موقعة، توأم رقمي، إيقاف محلي | ACCEPTED (تنفيذي) |
| [0018](ADR-0018-human-tasks-native-executors.md) | المهام البشرية والمنفذات الأصلية وسياسات المهام | ACCEPTED (تنفيذي) |
| [0019](ADR-0019-planner-provenance-guard.md) | المخطط الهجين: حارس المنشأ وإعادة التحقق | ACCEPTED (تنفيذي) |
| [0020](ADR-0020-status-log-derivation.md) | تشغيل سجل الحالة واشتقاقه من مصفوفة التتبع | ACCEPTED (تنفيذي) |
| [0021](ADR-0021-supply-chain-checks.md) | فحوص سلسلة التوريد: SBOM والتراخيص والأسرار وpip-audit | ACCEPTED (تنفيذي) |
| [0022](ADR-0022-load-benchmark.md) | قياس الأحمال المتدرجة وفصل زمن التنسيق عن زمن القدرة | ACCEPTED (تنفيذي) |
| [0023](ADR-0023-unified-cli.md) | واجهة سطر أوامر موحدة `uao` للتشغيل والإدارة | ACCEPTED (تنفيذي) |
| [0024](ADR-0024-lease-wakeups.md) | إيقاظ طلبات الإيجار بإشعار الجاهزية (LISTEN/NOTIFY على PostgreSQL) بدل الاستطلاع كل 50ms | ACCEPTED (تنفيذي) |
| [0025](ADR-0025-admin-console-security.md) | نموذج الأمان وإمكانية الوصول للوحة الإدارة (CSP صارم، رمز في sessionStorage، بلا حقن HTML، اختبار متصفح حقيقي) | ACCEPTED (تنفيذي) |
| [0026](ADR-0026-single-lease-dispatcher.md) | طلب إيجار long-poll واحد لكل عامل يطلب كل الخانات الحرة بدل طلب لكل خيط تنفيذ | ACCEPTED (تنفيذي) |
| [0027](ADR-0027-state-store-connection-pool.md) | مجمع اتصالات محدود لقاعدة الحالة بدل اتصال لكل خيط (خادم HTTP خيط-لكل-طلب) | ACCEPTED (تنفيذي) |
| [0028](ADR-0028-node-secret-provider.md) | مزود أسرار محلي على العامل يحل مراجع `secretref:` بمنح صريح لكل مستأجر وقدرة ويمسح القيم من كل ما يُبلَّغ | ACCEPTED (تنفيذي) |
| [0029](ADR-0029-artifact-store.md) | مخزن artifacts بعنونة المحتوى وواجهة API بمصدر، تنزيل كمرفق فقط | ACCEPTED (تنفيذي) |

«ACCEPTED (تنفيذي)» يعني أن الوكيل B اعتمده للتنفيذ ضمن صلاحياته؛ يبقى خاضعاً لمراجعة مالك المعمارية (UAO-P02-010) ويمكن استبداله بـADR لاحق.
