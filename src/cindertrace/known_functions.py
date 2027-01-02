"""The function names KQL has, so the validator can tell a misspelled one from a real one.

Names are case-sensitive, as they are in Kusto. Being listed here means Microsoft's engines know the
function, not that the lab can run it.
"""
from __future__ import annotations

import difflib

from .expr import AGGREGATES

# Kusto's own functions, as of December 2026. Older spellings that engines still accept are included.
_KUSTO = """
    abs acos ago all any around array_concat array_iff array_iif array_index_of array_length
    array_reverse array_rotate_left array_rotate_right array_shift_left array_shift_right array_slice
    array_sort_asc array_sort_desc array_split array_strcat array_sum arraylength asin assert atan atan2
    bag_has_key bag_keys bag_merge bag_pack bag_pack_columns bag_remove_keys bag_set_key bag_zip
    base64_decode_toarray base64_decode_toguid base64_decode_tostring base64_decodestring
    base64_encode_fromarray base64_encode_fromguid base64_encode_tostring base64_encodestring beta_cdf
    beta_inv beta_pdf bin bin_at bin_auto binary_and binary_not binary_or binary_shift_left
    binary_shift_right binary_xor bitset_count_ones case ceiling cluster coalesce column_ifexists
    column_names_of columnifexists convert_angle convert_energy convert_force convert_length
    convert_mass convert_speed convert_temperature convert_volume cos cot countof
    current_cluster_endpoint current_cursor current_database current_node_id current_principal
    current_principal_details current_principal_is_member_of cursor_after cursor_before_or_at
    cursor_current database datepart datetime_add datetime_diff datetime_list_timezones
    datetime_local_to_utc datetime_part datetime_utc_to_local dayofmonth dayofweek dayofyear dcount_hll
    degrees dynamic_to_json endofday endofmonth endofquarter endofweek endofyear entity_group erf erfc
    estimate_data_size exp exp10 exp2 extent_id extent_tags extentid external_table extract extract_all
    extract_json extractall extractjson floor format_bytes format_datetime format_ipv4 format_ipv4_mask
    format_timespan gamma geo_angle geo_azimuth geo_closest_point_on_line geo_closest_point_on_polygon
    geo_distance_2points geo_distance_point_to_line geo_distance_point_to_polygon geo_from_wkt
    geo_geohash_neighbors geo_geohash_to_central_point geo_geohash_to_polygon geo_h3cell_children
    geo_h3cell_level geo_h3cell_neighbors geo_h3cell_parent geo_h3cell_rings geo_h3cell_to_central_point
    geo_h3cell_to_polygon geo_info_from_ip_address geo_intersection_2lines geo_intersection_2polygons
    geo_intersection_line_with_polygon geo_intersects_2lines geo_intersects_2polygons
    geo_intersects_line_with_polygon geo_line_buffer geo_line_centroid geo_line_densify
    geo_line_interpolate_point geo_line_length geo_line_locate_point geo_line_simplify
    geo_line_to_s2cells geo_point_buffer geo_point_in_circle geo_point_in_polygon geo_point_to_geohash
    geo_point_to_h3cell geo_point_to_s2cell geo_polygon_area geo_polygon_buffer geo_polygon_centroid
    geo_polygon_densify geo_polygon_perimeter geo_polygon_simplify geo_polygon_to_h3cells
    geo_polygon_to_s2cells geo_s2cell_neighbors geo_s2cell_to_central_point geo_s2cell_to_polygon
    geo_simplify_polygons_array geo_union_lines_array geo_union_polygons_array getmonth getquarter
    gettype getyear graph gzip_compress_to_base64_string gzip_decompress_from_base64_string
    has_any_index has_any_ipv4 has_any_ipv4_prefix has_ipv4 has_ipv4_prefix hash hash_combine hash_many
    hash_md5 hash_sha1 hash_sha256 hash_xxhash64 hll_isvalid hll_merge hourofday iff iif indexof
    indexof_regex ingestion_time inner_nodes ipv4_compare ipv4_is_in_any_range ipv4_is_in_range
    ipv4_is_match ipv4_is_private ipv4_netmask_suffix ipv4_range_to_cidr_list ipv6_compare
    ipv6_is_in_any_range ipv6_is_in_range ipv6_is_match isascii iscolumnexists isempty isfinite isinf
    isnan isnotempty isnotnull isnull isutf8 jaccard_index labels log log10 log2 loggamma make_datetime
    make_string make_timespan map materialized_view max_of merge_tdigest min_of monthofyear new_guid
    next node_degree_in node_degree_out node_id not notempty notnull now pack pack_all pack_array
    pack_dictionary parse_command_line parse_csv parse_ipv4 parse_ipv4_mask parse_ipv6 parse_ipv6_mask
    parse_json parse_path parse_url parse_urlquery parse_user_agent parse_version parse_xml parsejson
    parseurl parseurlquery percentile_array_tdigest percentile_tdigest percentiles_array_tdigest
    percentrank_tdigest pi pow prev punycode_domain_from_string punycode_domain_to_string
    punycode_from_string punycode_to_string radians rand range rank_tdigest regex_quote repeat replace
    replace_regex replace_string replace_strings reverse round row_cumsum row_id row_number row_rank
    row_rank_dense row_rank_min row_window_session rowstore_ordinal_range series_abs series_acos
    series_add series_asin series_atan series_ceiling series_cos series_cosine_similarity
    series_decompose series_decompose_anomalies series_decompose_forecast series_divide
    series_dot_product series_equals series_exp series_fft series_fill_backward series_fill_const
    series_fill_forward series_fill_linear series_fir series_fit_2lines series_fit_2lines_dynamic
    series_fit_line series_fit_line_dynamic series_fit_poly series_floor series_greater
    series_greater_equals series_ifft series_iir series_less series_less_equals series_log
    series_magnitude series_multiply series_not_equals series_outliers series_pearson_correlation
    series_periods_detect series_periods_validate series_pow series_product series_seasonal series_sign
    series_sin series_stats series_stats_dynamic series_subtract series_sum series_tan set_difference
    set_equals set_has_element set_intersect set_union sign sin split sqrt startofday startofmonth
    startofquarter startofweek startofyear stored_query_result strcat strcat_array strcat_delim strcmp
    string_size strlen strrep substring table tan tdigest_isvalid tdigest_merge to_utf8 tobool toboolean
    todatetime todecimal todouble todynamic toguid tohex toint tolong tolower toobject toreal tostring
    totime totimespan toupper translate treepath trim trim_end trim_start unicode_codepoints_from_string
    unicode_codepoints_to_string unixtime_microseconds_todatetime unixtime_milliseconds_todatetime
    unixtime_nanoseconds_todatetime unixtime_seconds_todatetime url_decode url_encode
    url_encode_component week_of_year weekofyear welch_test zip zlib_compress_to_base64_string
    zlib_decompress_from_base64_string
"""

# Typed literals (``long(5)``, ``real(null)``) and query statements that read like calls.
_LITERALS = """
    bool boolean date datetime decimal double dynamic guid int long real string time timespan uuid
    datatable externaldata materialize toscalar
"""

# Aggregations KQL still accepts under an older or less common name. The DSL doesn't treat these as
# aggregations; they are listed so the message about them isn't "unknown function".
_OTHER_AGGREGATES = """
    anyif argmax argmin covariance covarianceif covariancep covariancepif make_dictionary makelist makeset
"""

# Added by Defender XDR, Sentinel and Azure Monitor on top of Kusto.
_SERVICE = """
    AssignedIPAddresses DeviceFromIP FileProfile SeenBy
    adx app arg resource workspace
"""

KNOWN_FUNCTIONS = AGGREGATES | frozenset(" ".join((_KUSTO, _LITERALS, _OTHER_AGGREGATES, _SERVICE)).split())

_BY_LOWER = {name.lower(): name for name in sorted(KNOWN_FUNCTIONS)}


def is_known_function(name: str) -> bool:
    """True for a function KQL has. Names starting with ``_`` (Sentinel's ``_GetWatchlist``) always pass."""
    return name in KNOWN_FUNCTIONS or name.startswith("_")


def similar_functions(name: str) -> list[str]:
    """Up to three real function names close to ``name``, best first; empty when nothing is close."""
    exact = _BY_LOWER.get(name.lower())
    if exact:
        return [exact]  # only the capitals are wrong
    return difflib.get_close_matches(name, sorted(KNOWN_FUNCTIONS), n=3, cutoff=0.8)
