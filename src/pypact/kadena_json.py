from pathlib import Path
import simplejson
import fastjsonschema
from .kadena_exceptions import KadenaJsonException, KadenaTimeoutError
from pprint import pprint

def dumps(data_in):
    return simplejson.dumps(data_in, encoding='latin1', use_decimal=True)


def loads(data, validator=None):
    if isinstance(data, (str, bytes)):
        try:
            data = simplejson.loads(data, encoding='latin1', use_decimal=True)
        except simplejson.JSONDecodeError as excp:
            raise KadenaJsonException("Error in JSON Syntax")
    if 'status' in data and data['status']=='timeout':
        raise KadenaTimeoutError("Tiemout received")


    if validator:
        try:
            data = validator(data)
        except fastjsonschema.JsonSchemaException as excp:
            pprint(data)
            raise KadenaJsonException("Error in JSON grammar")

    return data

CURRENT_PATH = Path(__file__).parent.resolve()

def compile_validator(json_file):
    def read_handler(x):
        with open(CURRENT_PATH.joinpath("json_schemas",x)) as fd:
            return simplejson.load(fd)


    with open(CURRENT_PATH.joinpath("json_schemas",json_file), "r") as fd_in:
        return fastjsonschema.compile(simplejson.load(fd_in), handlers = {"":read_handler})

validate_pact_req_key_list = compile_validator("req_keys_list_schema.json")
validate_chainweb_info = compile_validator("chainweb_info_schema.json")
validate_module_meta = compile_validator("module_metadata.json")
validate_pact_event = compile_validator("pact_event_schema.json")
validate_pact_error = compile_validator("pact_error_schema.json")
validate_pact_result = compile_validator("pact_result_schema.json")
validate_pact_continuation = compile_validator("pact_continuation_schema.json")
