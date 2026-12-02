<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). Any copy, port,
 * translation or rewrite of this file, by any person or tool, must keep these lines and the
 * BSD-2-Clause licence text; removing them infringes the author's copyright.
 */

namespace OPNsense\FileTypes;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class FileTypes extends BaseModel
{
    /**
     * The row of one type: the one that is there, or a new one with the model's defaults - Allow, matched by its
     * content and by its extension - as the Intrusion Detection's model gives its rulesets (IDS::getFileNode()). A
     * new row is saved only when the caller saves.
     * @param string $id a type of types.json, checked by the caller
     */
    public function getTypeNode($id)
    {
        foreach ($this->types->type->iterateItems() as $row) {
            if ((string)$row->name === $id) {
                return $row;
            }
        }
        $row = $this->types->type->Add();
        $row->name = $id;
        return $row;
    }

    /**
     * Beside each field's own checks: one row a type - a second would leave the rules to whichever the reader takes
     * first - said on the second row's name.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $seen = [];
        foreach ($this->types->type->iterateItems() as $uuid => $row) {
            $name = (string)$row->name;
            if (isset($seen[$name])) {
                $messages->appendMessage(new Message(gettext('This file type has a row already.'),
                    'types.type.' . $uuid . '.name'));
            }
            $seen[$name] = true;
        }
        return $messages;
    }
}
