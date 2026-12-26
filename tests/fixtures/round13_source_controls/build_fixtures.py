"""Authoring receipt: expected sets are fixed tables, with no production imports.

Running this script reconstructs the checked-in complete XML/JSON controls.
Tests consume those static files; they do not run this script to make an oracle.
"""
import json
from pathlib import Path
from xml.sax.saxutils import escape

BASE = Path(__file__).parent
NS = 'urn:oasis:names:tc:xacml:3.0:core:schema:wd-17'
XSD = 'http://www.w3.org/2001/XMLSchema#'
F = 'urn:oasis:names:tc:xacml:1.0:function:'
CAT = {'user': 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject',
       **{s: 'urn:oasis:names:tc:xacml:3.0:attribute-category:'+n for s,n in
          [('object','resource'),('action','action'),('environment','environment')]}}
RULE = 'urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:permit-overrides'
POLICY = 'urn:oasis:names:tc:xacml:1.0:policy-combining-algorithm:permit-overrides'
manifest = {'provenance': 'Expected parsed domains and permitted index tuples are hand-specified independently of source extraction, graph predicates, and SMT formulas. Every unlisted tuple is denied. Indices follow schema attribute/domain order.',
            'accepted': [], 'rejected_xml': [], 'rejected_schema': []}

def save(name, text): (BASE/name).write_text(text, encoding='utf-8')
def jsave(name, obj): save(name, json.dumps(obj, indent=2)+'\n')
def attr(aid, kind, domain, side='user', datatype=None, parents=None):
    out = {'id': aid, 'side': side, 'kind': kind, 'domain': domain}
    if datatype: out['datatype'] = datatype
    if parents: out['parents'] = parents
    return out

def schema(name, attrs, domains, tz=None):
    raw = {'attributes': attrs+[attr('action','categorical',['read','write'],'action')], 'action_id': 'action'}
    if tz: raw['fixed_timezone'] = tz
    jsave(name+'.schema.json',raw)
    return name+'.schema.json', domains+[['read','write']]

def value(dt, v): return f'<AttributeValue DataType="{XSD+dt}">{escape(str(v))}</AttributeValue>'
def designator(aid, dt, side='user'):
    return f'<AttributeDesignator AttributeId="{aid}" Category="{CAT[side]}" DataType="{XSD+dt}" MustBePresent="true"/>'
def compare(aid, dt, literal, op='equal', order='attribute-first', side='user', extract=True, function=None):
    d = designator(aid,dt,side)
    if extract: d = f'<Apply FunctionId="{F+dt}-one-and-only">{d}</Apply>'
    v = value(dt,literal)
    children = d+v if order=='attribute-first' else v+d
    return f'<Apply FunctionId="{function or F+dt+"-"+op}">{children}</Apply>'
def boolean(fn,*nodes): return f'<Apply FunctionId="{F+fn}">'+''.join(nodes)+'</Apply>'
def match(aid,dt,literal,op='equal',side='user'):
    return f'<Match MatchId="{F+dt+"-"+op}">'+value(dt,literal)+designator(aid,dt,side)+'</Match>'
def target(*matches):
    return '<Target><AnyOf><AllOf>'+''.join(matches)+'</AllOf></AnyOf></Target>' if matches else '<Target/>'
def rule(expr=None,rid='control',rule_target=None):
    return f'<Rule RuleId="{rid}" Effect="Permit">'+(rule_target or target(match('action','string','read',side='action')))+(f'<Condition>{expr}</Condition>' if expr else '')+'</Rule>'
def policy(rules,pid='controls',policy_target=None,algorithm=RULE):
    return f'<Policy xmlns="{NS}" PolicyId="{pid}" RuleCombiningAlgId="{algorithm}">'+(policy_target or target())+rules+'</Policy>'
def accepted(name,sc,domains,xml,indices,rationale,**extra):
    save(name+'.xml',xml+'\n')
    manifest['accepted'].append({'id':name,'xml':name+'.xml','schema':sc,'expected_domains':domains,'permit_indices':indices,'rationale':rationale,**extra})

# Fixed finite truth tables: no comparison evaluator computes these sets.
ORDERS = {
    'attribute-first': {'equal':[1],'less-than':[0],'less-than-or-equal':[0,1],'greater-than':[2],'greater-than-or-equal':[1,2]},
    'literal-first': {'equal':[1],'less-than':[2],'less-than-or-equal':[1,2],'greater-than':[0],'greater-than-or-equal':[0,1]},
}
for name,kind,dt,domain,expected,literal,side,tz in [
    ('integer','integer','integer',[-1,0,1],[-1,0,1],'0','user',None),
    ('double','real','double',['0.5','1','2'],['0.5','1','2'],'1','user',None),
    ('time','time','time',['11:59:59','12:00:00','12:00:01'],[43199,43200,43201],'12:00:00','environment','+07:00')]:
    sc,domains = schema(name,[attr('x',kind,domain,side)],[expected],tz)
    for order,ops in ORDERS.items():
        for op,indices in ops.items():
            accepted(f'{name}-{op}-{order}',sc,domains,policy(rule(compare('x',dt,literal,op,order,side))),[[i,0] for i in indices],f'{order} {op} compares against middle literal {literal}; only read is admitted.')
for name,dt,literal,indices,rationale in [
    ('integer','integer','2',[0,1,2],'All -1,0,1 are less than 2.'),
    ('double','double','0.75',[0],'Only 0.5 is less than exactly representable 0.75.'),
    ('time','time','12:00:02',[0,1,2],'All three whole-second values precede 12:00:02.')]:
    c = next(c for c in manifest['accepted'] if c['id'].startswith(name+'-'))
    accepted(name+'-outside-domain-threshold',c['schema'],c['expected_domains'],policy(rule(compare('x',dt,literal,'less-than',side='environment' if name=='time' else 'user'))),[[i,0] for i in indices],rationale)
sc,domains = schema('double-boundary',[attr('x','real',['9007199254740992','9007199254740994'])],[['9007199254740992','9007199254740994']])
accepted('double-exact-2pow53',sc,domains,policy(rule(compare('x','double','9007199254740992'))),[[0,0]],'2^53 equals itself and differs from 2^53+2. The rounding neighbor is a rejection case.')
sc,domains = schema('boolean',[attr('x','boolean',['false','true'])],[[False,True]])
for lexical,index in [('false',0),('0',0),('true',1),('1',1)]:
    for order in ORDERS:
        accepted('boolean-'+lexical+'-'+order,sc,domains,policy(rule(compare('x','boolean',lexical,order=order))),[[index,0]],f'Exact lexical {lexical} denotes Boolean domain index {index}.')
sc,domains = schema('boolean-numeric',[attr('x','boolean',['0','1'])],[[False,True]])
accepted('boolean-numeric-domain',sc,domains,policy(rule(compare('x','boolean','1'))),[[1,0]],'Schema 0/1 denotes false/true; literal 1 selects true.')
sc,domains = schema('string',[attr('x','categorical',[' editor ','editor'])],[[' editor ','editor']])
for order in ORDERS:
    accepted('string-space-'+order,sc,domains,policy(rule(compare('x','string',' editor ',order=order,extract=False))),[[0,0]],'String whitespace is preserved: the spaced value differs from editor.')
sc,domains = schema('uri',[attr('x','categorical',['  urn:team:alpha\t\n beta  ','urn:team:other'],datatype='anyURI')],[['urn:team:alpha beta','urn:team:other']])
for order in ORDERS:
    accepted('uri-collapse-'+order,sc,domains,policy(rule(compare('x','anyURI','\t urn:team:alpha\r\n  beta \t',order=order))),[[0,0]],'XML whitespace collapses to one interior space and trims boundaries in schema and source.')
sc,domains = schema('ordinal',[attr('x','ordinal',[1,2,3],datatype='integer')],[[1,2,3]])
for order in ORDERS:
    accepted('ordinal-less-than-'+order,sc,domains,policy(rule(compare('x','integer','2','less-than',order))),[[0 if order=='attribute-first' else 2,0]],'Declared ordinal order 1<2<3 agrees with numeric order here; reversing operands selects the other endpoint.')
sc,domains = schema('hierarchy',[attr('x','hierarchical',['Faculty','Science','Arts','Other'],parents=[['Science','Faculty'],['Arts','Faculty']])],[['Faculty','Science','Arts','Other']])
for order in ORDERS:
    accepted('hierarchy-'+order,sc,domains,policy(rule(compare('x','string','Faculty',order=order,function='urn:example:function:in-subtree'))),[[0,0],[1,0],[2,0]],'Artifact subtree membership includes Faculty, Science, Arts and excludes Other.')
sc,domains = schema('nested',[attr('x','integer',[-1,0,1]),attr('flag','boolean',['false','true'],'environment')],[[-1,0,1],[False,True]])
expr = boolean('and',boolean('or',boolean('and',compare('x','integer','0','less-than'),compare('flag','boolean','true',side='environment')),boolean('and',compare('x','integer','0','greater-than'),compare('flag','boolean','false',side='environment'))),compare('action','string','read',side='action'))
accepted('nested-boolean',sc,domains,policy(rule(expr)),[[0,1,0],[2,0,0]],'Only (-1,true,read) and (1,false,read) satisfy the nested conjunction/disjunction.')
sc,domains = schema('inheritance',[attr('role','categorical',['editor','viewer']),attr('resource','categorical',['report','invoice'],'object'),attr('x','integer',[0,1,2])],[['editor','viewer'],['report','invoice'],[0,1,2]])
leaf = policy(rule(boolean('or',compare('x','integer','1'),compare('x','integer','2'))),pid='leaf',policy_target=target(match('resource','string','report',side='object')))
xml = f'<PolicySet xmlns="{NS}" PolicySetId="root" PolicyCombiningAlgId="{POLICY}">'+target(match('role','string','editor'))+f'<PolicySet PolicySetId="middle" PolicyCombiningAlgId="{POLICY}">'+target(match('x','integer','1','less-than-or-equal'))+leaf+'</PolicySet></PolicySet>'
accepted('inherited-targets',sc,domains,xml,[[0,0,1,0],[0,0,2,0]],'Root editor AND middle 1<=x AND leaf report AND rule read AND (x=1 OR x=2).')
sc,domains = schema('target-alternatives',[attr('role','categorical',['editor','viewer','outsider']),attr('resource','categorical',['report','invoice','memo'],'object')],[['editor','viewer','outsider'],['report','invoice','memo']])
root_target = '<Target><AnyOf><AllOf>'+match('role','string','editor')+'</AllOf><AllOf>'+match('role','string','viewer')+'</AllOf></AnyOf><AnyOf><AllOf>'+match('resource','string','report',side='object')+'</AllOf><AllOf>'+match('resource','string','invoice',side='object')+'</AllOf></AnyOf></Target>'
accepted('target-cartesian-alternatives',sc,domains,policy(rule(),policy_target=root_target),[[0,0,0],[0,1,0],[1,0,0],[1,1,0]],'Two AnyOf containers conjunct their alternatives: role editor/viewer AND resource report/invoice AND read; outsiders and memo are excluded.')
sc,domains = schema('action-alternatives',[attr('x','integer',[0,1])],[[0,1]])
expr = boolean('and',compare('x','integer','1'),boolean('or',compare('action','string','read',side='action'),compare('action','string','write',side='action')))
accepted('action-alternative-branches',sc,domains,policy(rule(expr,rule_target='<Target/>')),[[1,0],[1,1]],'x=1 permits both explicitly listed actions; x=0 permits neither.')
sc,domains = schema('duplicate',[attr('x','integer',[0,1])],[[0,1]])
expr = compare('x','integer','1')
xml = f'<PolicySet xmlns="{NS}" PolicySetId="duplicate-root" PolicyCombiningAlgId="{POLICY}"><Target/>'+policy(rule(expr,'same')+rule(expr,'other'),pid='first')+policy(rule(expr,'same'),pid='second')+'</PolicySet>'
accepted('duplicate-identities',sc,domains,xml,[[1,0]],'Three semantically identical rules retain identity, including repeated RuleId under different policy paths.',expected_source_identities=[['duplicate-root','first','same'],['duplicate-root','first','other'],['duplicate-root','second','same']],expected_applicable_occurrences=3)
seed = next(c for c in manifest['accepted'] if c['id']=='integer-equal-attribute-first')
seed_xml = (BASE/seed['xml']).read_text().strip()
for version,alg in [('1.0','ordered-permit-overrides'),('3.0','permit-overrides'),('3.0','ordered-permit-overrides'),('3.0','deny-unless-permit')]:
    rid = f'urn:oasis:names:tc:xacml:{version}:rule-combining-algorithm:{alg}'
    pid = f'urn:oasis:names:tc:xacml:{version}:policy-combining-algorithm:{alg}'
    xml = f'<PolicySet xmlns="{NS}" PolicySetId="alg-root" PolicyCombiningAlgId="{pid}"><Target/>'+seed_xml.replace(RULE,rid)+'</PolicySet>'
    accepted('combining-'+version+'-'+alg,seed['schema'],seed['expected_domains'],xml,[[1,0]],'Total Permit-only rules reduce this exact rule/policy algorithm to matching-request disjunction.')

def reject(name,xml,sc,reason):
    save('reject-'+name+'.xml',xml+'\n')
    manifest['rejected_xml'].append({'id':name,'xml':'reject-'+name+'.xml','schema':sc,'reason':reason})
def altered_literal(source,new):
    start = source.index('<AttributeValue DataType="'+XSD,source.index('<Condition>'))
    finish = source.index('</AttributeValue>',start)
    begin = source.index('>',start)+1
    return source[:begin]+escape(new)+source[finish:]
for group,bad_values in [('time',['12:00:00.1','12:00:00.9','12:00:00Z','12:00:00+07:00','24:00:00','12:00:60']),('double',['9007199254740993','0.1','NaN','INF','-INF','1e9999','1e-9999']),('boolean',['TRUE','False','yes','2'])]:
    c = next(c for c in manifest['accepted'] if c['id']==group+'-equal-attribute-first' or c['id']==group+'-true-attribute-first')
    source = (BASE/c['xml']).read_text().strip()
    for i,bad in enumerate(bad_values):
        reject(f'{group}-literal-{i}',altered_literal(source,bad),c['schema'],f'Unsupported {group} literal {bad!r} must be rejected, including outside the finite domain.')
for i,alg in enumerate(['urn:spoof:permit-overrides',RULE.upper(),RULE.replace('rule-combining','policy-combining'),'urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:deny-overrides','']):
    reject('algorithm-'+str(i),seed_xml.replace(RULE,alg),seed['schema'],'An exact admitted combining ID is required in the correct rule family.')
for name,xml,reason in [
    ('category-cross-side',seed_xml.replace(CAT['user'],CAT['object']),'Same AttributeId in another category must not collapse to the user attribute.'),
    ('category-spoof',seed_xml.replace(CAT['user'],'urn:spoof:subject'),'Substring category is not an identity contract.'),
    ('category-case',seed_xml.replace(CAT['user'],CAT['user'].upper()),'Category is case-sensitive.'),
    ('issuer',seed_xml.replace('AttributeId="x"','AttributeId="x" Issuer="department"'),'Issuer-qualified identity is outside the profile.'),
    ('issuer-empty',seed_xml.replace('AttributeId="x"','AttributeId="x" Issuer=""'),'Any Issuer attribute is outside the no-Issuer grammar.'),
    ('missing-category',seed_xml.replace(' Category="'+CAT['user']+'"',''),'Category is required.'),
    ('missing-effect',seed_xml.replace(' Effect="Permit"',''),'Missing Effect is not an implicit Permit.'),
    ('lowercase-effect',seed_xml.replace('Effect="Permit"','Effect="permit"'),'Effect spelling is exact.'),
    ('deny',seed_xml.replace('Effect="Permit"','Effect="Deny"'),'Deny is outside this profile.'),
    ('missing-policy-id',seed_xml.replace(' PolicyId="controls"',''),'PolicyId is required.'),
    ('missing-rule-id',seed_xml.replace(' RuleId="control"',''),'RuleId is required.'),
    ('missing-policy-target',seed_xml.replace('<Target/>','',1),'Every Policy requires Target.'),
    ('duplicate-policy-target',seed_xml.replace('<Target/>','<Target/><Target/>',1),'Duplicate Policy Targets are rejected.'),
    ('duplicate-rule-target',seed_xml.replace('<Rule RuleId="control" Effect="Permit">','<Rule RuleId="control" Effect="Permit"><Target/>'),'Duplicate Rule Targets are rejected.'),
    ('duplicate-condition',seed_xml.replace('</Condition>','</Condition><Condition>'+compare('x','integer','1')+'</Condition>'),'Duplicate Conditions are rejected.'),
    ('namespace',seed_xml.replace(NS,'urn:spoof:schema'),'Namespace must match exactly.'),
    ('tag-case',seed_xml.replace('<Target/>','<target/>',1),'Tags are case-sensitive.'),
    ('attribute-case',seed_xml.replace('RuleId="control"','ruleid="control"'),'Attributes are case-sensitive.'),
    ('unknown-attribute',seed_xml.replace('RuleId="control"','RuleId="control" Surprise="yes"'),'Unexpected attributes are rejected.'),
    ('root-rule',f'<Rule xmlns="{NS}" RuleId="root" Effect="Permit"><Target/></Rule>','Root must be Policy or PolicySet.'),
    ('root-wrapper',f'<Wrapper xmlns="{NS}">'+seed_xml+'</Wrapper>','Wrapper is not an accepted root.'),
    ('policy-child-policy',seed_xml.replace('</Policy>',policy(rule(compare('x','integer','1')),pid='illegal')+'</Policy>'),'Policy cannot contain Policy.'),
    ('function-spoof',seed_xml.replace(F+'integer-equal','urn:spoof:integer-equal'),'Predicate functions require exact IDs.'),
    ('extraction-spoof',seed_xml.replace(F+'integer-one-and-only','urn:spoof:integer-one-and-only'),'Extraction functions require exact IDs.'),
    ('datatype-mismatch',seed_xml.replace(XSD+'integer',XSD+'double'),'Datatype must match schema.'),
    ('must-be-present-invalid',seed_xml.replace('MustBePresent="true"','MustBePresent="yes"'),'MustBePresent follows exact Boolean lexical forms.'),
]: reject(name,xml,seed['schema'],reason)
start = seed_xml.index('<Match '); end = seed_xml.index('</Match>',start)
block = seed_xml[start:end]; vs = block.index('<AttributeValue'); ve = block.index('</AttributeValue>')+len('</AttributeValue>'); ds = block.index('<AttributeDesignator'); de = block.index('/>',ds)+2
reject('match-swapped-operands',seed_xml[:start]+block[:vs]+block[ds:de]+block[vs:ve]+seed_xml[end:],seed['schema'],'Match requires literal followed by designator.')

def reject_schema(name,raw,reason):
    jsave('reject-'+name+'.schema.json',raw)
    manifest['rejected_schema'].append({'id':name,'schema':'reject-'+name+'.schema.json','reason':reason})
for group,bad_values in [('time',['12:00:00.1','12:00:00.9','12:00:00Z']),('double',['9007199254740993','0.1','NaN','INF']),('boolean',['TRUE','False','2'])]:
    for i,bad in enumerate(bad_values):
        raw = json.loads((BASE/(group+'.schema.json')).read_text())
        raw['attributes'][0]['domain'][0] = bad
        reject_schema(f'{group}-domain-{i}',raw,'Domain values must follow the same exact datatype lexical profile.')
raw = json.loads((BASE/'time.schema.json').read_text()); del raw['fixed_timezone']
reject_schema('time-missing-timezone',raw,'TIME requires a common fixed timezone.')
for tz in ['Z','+7:00','+14:01','+15:00','-00:00']:
    raw = json.loads((BASE/'time.schema.json').read_text()); raw['fixed_timezone'] = tz
    reject_schema('timezone-'+tz.replace(':','').replace('+','plus').replace('-','minus'),raw,'Fixed timezone must be canonical +/-HH:MM; negative zero and Z are excluded.')
raw = json.loads((BASE/'uri.schema.json').read_text()); raw['attributes'][0]['domain'] = ['urn:x',' \t urn:x \r\n']
reject_schema('uri-collapsed-duplicates',raw,'Equivalent collapsed URI spellings cannot create two domain identities.')
jsave('controls.json',manifest)
save('README.md','# Independent complete-source controls\n\ncontrols.json contains hand-specified parsed domains and permitted index tuples. Every unlisted tuple is denied. XML fixtures are complete documents. Positive fixtures use no importer-derived oracle. Tests load fixed expected sets, import each source, and compare graph and SMT decisions over every finite-domain tuple. Negative fixtures record independent intended rejection boundaries.\n\nThe three-value comparison truth tables are explicit constants in build_fixtures.py, which imports no production module. Hierarchy membership and declared ordinal order are artifact extensions. This is a targeted assurance suite, not a full raw-XACML evaluator.\n')
print({k:len(manifest[k]) for k in ['accepted','rejected_xml','rejected_schema']})
