import type {ScanResult} from '../lib/types';
export default function DeepToolStatus({result}:{result:ScanResult|null}){
 const details=(rows:{location:string;evidence:string}[])=><details><summary>النتائج المنقّحة ({rows.length})</summary>{rows.slice(0,25).map((f,i)=><p key={i}><code dir="ltr">{f.location}</code><br/>{f.evidence}</p>)}{rows.length>25&&<p>التقرير المحمّل يحتوي جميع النتائج.</p>}</details>;
 const local=result?.secretTools??[];if(!local.length)return null;
 return <section className="security-boundary" aria-label="حالة أدوات الأمان"><h3>أدوات الأمان — حالة كل مصدر</h3><p>نتائج المحرك المحلي لفحص الأسرار معروضة بشكل مستقل.</p><table><thead><tr><th>الأداة</th><th>الحالة</th><th>التنفيذ</th></tr></thead><tbody>{local.map(source=><tr key={'local/'+source.tool}><td dir="ltr">{source.tool}</td><td>{source.state==='ok'?'اكتملت':'غير مكتملة'} <code>{source.state==='ok'?'ok':'incomplete'}</code></td><td>مطابقة نصية محلية · {source.findings.length} نتائج منقّحة · بلا تحقق شبكي من المفاتيح{details(source.findings)}</td></tr>)}</tbody></table></section>;
}
