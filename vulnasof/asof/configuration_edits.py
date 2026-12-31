"""Locate uniquely verifiable match deltas inside OR configuration nodes."""
from vulnasof.sources.product_history import canonical_key, canonical_node


def leaf_or(roots):
    if roots is None:
        return True
    return len(roots) == 1 and roots[0]['operator'] == 'OR' and not roots[0]['negate'] and not roots[0]['children']


def matching_paths(node, matches, path):
    paths = []
    if node['operator'] == 'OR' and not node['negate']:
        remaining = list(node['matches'])
        for match in matches:
            if match not in remaining:
                break
            remaining.remove(match)
        else:
            paths.append(path)
    for child_index, child in enumerate(node['children']):
        paths.extend(matching_paths(child, matches, (*path, child_index)))
    return paths


def replace_node(node, path, replacement):
    if not path:
        return replacement
    children = list(node['children'])
    child_index = path[0]
    child = replace_node(children[child_index], path[1:], replacement)
    if child is None:
        del children[child_index]
    else:
        children[child_index] = child
    if not children and not node['matches']:
        return None
    return canonical_node(node['operator'], node['negate'], children, node['matches'])


def edit_partial_or(configurations, removal, addition):
    """Edit a match-only OR delta only when exactly one containing OR exists.

    CPE remap history can omit unchanged matches and configuration prerequisites.
    Ambiguous locations and structural partial edits cannot be verified here.
    """
    if not leaf_or(removal) or not leaf_or(addition) or not removal[0]['matches']:
        return configurations, 'expected configuration missing; structural partial edit unsupported'
    paths = []
    for root_index, root in enumerate(configurations):
        paths.extend(matching_paths(root, removal[0]['matches'], (root_index,)))
    if len(paths) != 1:
        return configurations, 'expected configuration missing' if not paths else 'ambiguous partial OR edit'
    path = paths[0]
    container = configurations[path[0]]
    for child_index in path[1:]:
        container = container['children'][child_index]
    matches = list(container['matches'])
    for match in removal[0]['matches']:
        matches.remove(match)
    if addition is not None:
        matches.extend(addition[0]['matches'])
    replacement = None
    if matches or container['children']:
        replacement = canonical_node('OR', False, container['children'], matches)
    roots = list(configurations)
    root = replace_node(roots[path[0]], path[1:], replacement)
    if root is None:
        del roots[path[0]]
    else:
        roots[path[0]] = root
    return sorted(roots, key=canonical_key), None
