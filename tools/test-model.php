<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The plugin's model (models/OPNsense/FileTypes/FileTypes.php and FileTypes.xml), run as a Save runs it, with
 * stand-ins for what it reaches of OPNsense: BaseModel - an ArrayField's rows, its Add(), its fields' own checks
 * giving nothing here, as for valid entries - and Message.
 *
 * What is checked: the row of a type found, or made with the type's id when there is none, and made once; two rows
 * of one type refused on the second's name, one row a type taken. The model's XML is held to types.json by
 * tools/test-rules.py.
 *
 *   php tools/test-model.php
 */

namespace OPNsense\Base\Messages {
    class Message
    {
        private $message;
        private $field;

        public function __construct($message, $field = '')
        {
            $this->message = $message;
            $this->field = $field;
        }

        public function getMessage()
        {
            return $this->message;
        }

        public function getField()
        {
            return $this->field;
        }
    }
}

namespace OPNsense\Base {
    class Messages implements \IteratorAggregate
    {
        public $all = [];

        public function appendMessage($message)
        {
            $this->all[] = $message;
        }

        public function getIterator(): \Iterator
        {
            return new \ArrayIterator($this->all);
        }
    }

    class Rows
    {
        public $rows = [];
        public $added = 0;

        public function iterateItems()
        {
            foreach ($this->rows as $uuid => $row) {
                yield $uuid => $row;
            }
        }

        public function Add()
        {
            $this->added++;
            $row = new \stdClass();
            $row->name = '';
            $row->action = 'allow';
            $this->rows['new-' . $this->added] = $row;
            return $row;
        }
    }

    abstract class BaseModel
    {
        public $types;

        public function __construct()
        {
            $this->types = (object)['type' => new Rows()];
        }

        public function performValidation($validateFullModel = false)
        {
            return new Messages();
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    $root = dirname(__DIR__);
    require $root . '/src/opnsense/mvc/app/models/OPNsense/FileTypes/FileTypes.php';

    use OPNsense\FileTypes\FileTypes;

    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        } else {
            echo "ok   $what\n";
        }
    }

    function row($name, $action = 'allow')
    {
        $row = new stdClass();
        $row->name = $name;
        $row->action = $action;
        return $row;
    }

    /* the row of a type */
    $model = new FileTypes();
    $model->types->type->rows = ['u1' => row('pdf', 'block'), 'u2' => row('programs', 'log')];
    $got = $model->getTypeNode('programs');
    check($got === $model->types->type->rows['u2'] && $model->types->type->added === 0, 'getTypeNode: the row there');
    $got = $model->getTypeNode('android');
    check($got->name === 'android' && $got->action === 'allow' && $model->types->type->added === 1,
        'getTypeNode: none there - one made with the type\'s id and the defaults');
    $again = $model->getTypeNode('android');
    check($again === $got && $model->types->type->added === 1, 'getTypeNode again: the row just made, not a second');

    /* one row a type */
    $model = new FileTypes();
    $model->types->type->rows = ['u1' => row('pdf'), 'u2' => row('scripts'), 'u3' => row('pdf')];
    $said = [];
    foreach ($model->performValidation() as $message) {
        $said[] = [$message->getField(), $message->getMessage()];
    }
    check($said === [['types.type.u3.name', 'This file type has a row already.']], 'two rows of one type: the second refused, on its name');
    $model->types->type->rows = ['u1' => row('pdf'), 'u2' => row('scripts')];
    check(iterator_count($model->performValidation()) === 0, 'one row a type: nothing said');

    /* The model's XML against types.json and the scripts' defaults is checked by tools/test-rules.py, in Python:
       a PHP without its XML extension runs this file all the same. */

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
