//! Independent exact-value controls for the supported native integer editions.

use fortress_core::program_semantics::native_body::{
    NativeBodyError, NativeBodyInput, NativeBodyLanguage, NativeBodyOutcome,
};
use fortress_core::project::EvaluationKey;
use fortress_core::semantic_analysis::{
    IntegerInterval, SemanticDomain, infer_native_scalar_output,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PIN: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn literal(value: &str) -> Value {
    json!({"kind": "integer", "value": value})
}

fn binary(operator: &str, left: &Value, right: &Value) -> Value {
    json!({"kind": "binary", "operator": operator, "left": left, "right": right})
}

fn output(
    language: NativeBodyLanguage,
    initial: Option<&str>,
    expression: &str,
    value: &Value,
    boolean_output: bool,
) -> Option<SemanticDomain> {
    let (path, source, selected) = match language {
        NativeBodyLanguage::Go => (
            "fixture.go",
            format!(
                "package fixture\nfunc selected() int64 {{ seed := int64({}); return {expression} }}",
                initial.expect("a runtime Go integer binding is required")
            ),
            "SIGNED_I64",
        ),
        NativeBodyLanguage::Python => (
            "fixture.py",
            format!("def selected():\n    return {expression}"),
            "PYTHON_BOUNDED_INTEGER",
        ),
    };
    let span = |start: usize, end| {
        let preceding = &source[..start];
        let line = preceding.bytes().filter(|value| *value == b'\n').count() + 1;
        let column = preceding.rsplit('\n').next().unwrap().len() + 1;
        json!({"path": path, "start_byte": start, "end_byte": end,
               "start_line": line, "start_byte_column": column})
    };
    let name = source.find("selected").unwrap();
    let begin = source.find("return").unwrap();
    let end = (begin + "return ".len()) + expression.len();
    let mut locals = Vec::new();
    let mut body = Vec::new();
    if let Some(initial) = initial {
        let start = source.find("seed").unwrap();
        let stop = source.find(';').unwrap();
        locals.push(json!({"name": "seed", "scalar": selected, "span": span(start, start + 4)}));
        body.push(json!({
            "kind": "let", "span": span(start, stop),
            "pattern": {"kind": "binding", "name": "seed"}, "value": literal(initial),
        }));
    }
    body.push(json!({"kind": "return", "span": span(begin, end), "value": value}));
    let declaration_start = if language == NativeBodyLanguage::Go {
        source.find("func").unwrap()
    } else {
        0
    };
    let reply = serde_json::to_vec(&json!({
        "status": "LOWERABLE",
        "symbol": {"name": "selected", "span": span(name, name + "selected".len()),
                   "declaration_span": span(declaration_start, source.len())},
        "parameters": [],
        "result_scalar": if boolean_output { "BOOL" } else { selected },
        "locals": locals,
        "body": body,
    }))
    .unwrap();
    let evaluation = EvaluationKey::new(PIN, PIN, PIN);
    let source_ref = format!("sha256:{:x}", Sha256::digest(source.as_bytes()));
    let input = NativeBodyInput {
        language,
        evaluation: &evaluation,
        exchange_ref: PIN,
        producer_ref: PIN,
        source_path: path,
        source_ref: &source_ref,
        source: source.as_bytes(),
        python_bool_parameters: &[],
    };
    assert!(matches!(
        input.admit(&reply),
        Err(NativeBodyError::InvalidResponse)
    ));
    assert!(matches!(
        input.admit_bound_calls(&reply),
        Err(NativeBodyError::InvalidResponse)
    ));
    let NativeBodyOutcome::Lowered(body) = input.admit_integer_operations(&reply).unwrap() else {
        panic!("exact supported native expression must lower");
    };
    infer_native_scalar_output(&body)
}

fn domain(type_id: &str, value: i128) -> SemanticDomain {
    SemanticDomain::integer(type_id, [IntegerInterval::new(value, value).unwrap()], [])
}

/// `T-AF-SEMANTIC-ANALYSIS-0001-R06-002`
/// Fortress requirement: AF-SEMANTIC-ANALYSIS-0001-R06
#[test]
fn native_go_integer_domains_wrap_instead_of_saturating() {
    let max = "9223372036854775807";
    let min = "-9223372036854775808";
    let seed = || json!({"kind": "binding", "name": "seed"});
    let cases = [
        (
            max,
            "seed + 1",
            binary("+", &seed(), &literal("1")),
            i128::from(i64::MIN),
        ),
        (
            min,
            "seed - 1",
            binary("-", &seed(), &literal("1")),
            i128::from(i64::MAX),
        ),
        (
            max,
            "(seed * 2) * -1",
            binary("*", &binary("*", &seed(), &literal("2")), &literal("-1")),
            2,
        ),
    ];
    for (initial, source, expression, expected) in cases {
        assert_eq!(
            output(
                NativeBodyLanguage::Go,
                Some(initial),
                source,
                &expression,
                false
            ),
            Some(domain("native_scalar:go:int64", expected)),
        );
    }
}

/// `T-AF-SEMANTIC-ANALYSIS-0001-R06-003`
/// Fortress requirement: AF-SEMANTIC-ANALYSIS-0001-R06
#[test]
fn native_python_integer_interpretation_requires_representable_intermediates() {
    let i64_max = "9223372036854775807";
    let high = "170141183460469231731687303715884105727";
    assert_eq!(
        output(
            NativeBodyLanguage::Python,
            None,
            &format!("{i64_max} * 2"),
            &binary("*", &literal(i64_max), &literal("2")),
            false,
        ),
        Some(domain(
            "native_scalar:python:bounded_integer",
            18_446_744_073_709_551_614
        )),
    );
    assert_eq!(
        output(
            NativeBodyLanguage::Python,
            None,
            &format!("({high} + 1) - 1"),
            &binary(
                "-",
                &binary("+", &literal(high), &literal("1")),
                &literal("1")
            ),
            false,
        ),
        None,
    );
    assert_eq!(
        output(
            NativeBodyLanguage::Python,
            None,
            &format!("{i64_max} + 1 > 0"),
            &binary(
                ">",
                &binary("+", &literal(i64_max), &literal("1")),
                &literal("0")
            ),
            true,
        ),
        Some(SemanticDomain::boolean("native_scalar:bool", [true])),
    );
}
